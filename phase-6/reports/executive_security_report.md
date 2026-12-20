# Sentinel-AI Unified Executive Security & Compliance Report

- **Generated (UTC):** `2026-12-20T12:04:54.085616+00:00`
- **Runtime Mode:** `docker`
- **Security Posture Score (As-a-Whole):** **`89.7/100` (Grade `A`, Risk `MODERATE` — Strong CNI Prototype Posture)**
- **System Operational Health:** **`100.0/100`** | **Penalty Points:** `-0`
- **Formula:** `(0.20*Platform + 0.25*NetworkAI + 0.25*InsiderUEBA + 0.30*Compliance) / sum(weights of available pillars) - Penalties`
- **Posture Band:** `STRONG POSTURE (Prototype Assessment)`
- **TLS Verification:** `True` (`elasticsearch-ca.pem`)

## 1. Cross-Module Status & Data Provenance

| Module | Status | Observed Metric | Data Provenance |
|---|---|---|---|
| Phase 1: ELK Telemetry Foundation | Operational | 690,067 events indexed | ES 9.5.2 | HTTPS Verified | LIVE_ELK |
| Phase 2: AI Models & Calibration | Prototype (Limited Generalization) | 79 features | Hybrid dev accuracy 99.26% | OFFLINE_EVAL |
| Phase 3: Real-Time Network Inference | Live Verified (Replay) | 4,997 flows indexed | 1,210 ATTACK alerts | LIVE_ELK (3051 tagged replay/test flows) |
| Phase 4: Insider Threat UEBA V3 | Operational (SPEDIA + V3) | 79 sessions | 26 active alerts | SPEDIA AUC 0.9206 | LIVE_ELK (30 synthetic + live auth) |
| Phase 5: Automated Compliance Audit | Full Prototype Evidence | Assessed 89.5% | Conservative 89.5% | Coverage 100.0% | 13 Automated + 17 Manual |

## 2. Live Telemetry Counts (Phase 1 Elasticsearch)

- `sentinel-windows-*`: **684,963**
- `sentinel-ml-alerts`: **4,997** (`ATTACK`: **1,210**, `BENIGN`: **3,787**, Replay `test_run=true`: **3,051**)
- `sentinel-insider-alerts`: **79** (`active alerts`: **26**)
- `sentinel-auth-*`: **28**

## 3. Compliance Metrics (Phase 5)

- **Assessed Compliance %:** `89.5%` *(assessed controls only)*
- **Conservative Readiness %:** `89.5%` *(treats 20 `Insufficient evidence` controls as unverified)*
- **Evidence Coverage %:** `100.0%` *(29 / 29 controls)*

## 4. Top Risky Insider Sessions (Phase 4)

| User | Sessions | Alerts | Max Risk | Avg Risk |
|---|---:|---:|---:|---:|
| `DESKTOP-839O98J\IT STOCK` | 31 | 8 | 100.0 | 35.41 |
| `DESKTOP-839O98J\sentinel_test` | 2 | 2 | 100.0 | 90.67 |
| `EMP_0008` | 3 | 2 | 100.0 | 53.14 |
| `EMP_0012` | 1 | 1 | 100.0 | 100.0 |
| `EMP_0045` | 1 | 1 | 100.0 | 100.0 |
| `EMP_0046` | 1 | 1 | 100.0 | 100.0 |
| `EMP_0061` | 1 | 1 | 100.0 | 100.0 |
| `EMP_0063` | 2 | 1 | 100.0 | 51.78 |

## 5. Priority Recommendations

- **[HIGH] Phase 5 Governance & Compliance:** Evidence Coverage is 100.0%! Priority remediation: close 7 Partially compliant controls.
- **[HIGH] Phase 3 Live Feature Contract:** Keep opt-in unit normalization (seconds -> microseconds) verified with duration_unit='seconds' and retrain end-to-end on real CNI captures before unsupervised live blocking.
- **[MEDIUM] Phase 4 Insider Telemetry:** Connect real database and file-audit logs alongside live Winlogbeat Security logs so DB/file features no longer rely on training global mean imputation.
- **[MEDIUM] Phase 1 Platform Resilience:** Configure single-node index replica=0 template & automated off-host Elasticsearch snapshots so cluster health moves from yellow/red historical shards to green with verified disaster recovery.

## 6. Prototype Disclaimer & Honest Limitations

> Automated academic security assessment prototype. Not an official NIST CSF 2.0 or ISO/IEC 27001:2022 certification. Organizational, people, and physical controls require human auditor verification.

- Development-split metrics (79 features) are not external validation; unseen Friday/external captures showed generalization gaps.
- Live CICFlowMeter exports duration in seconds while CICIDS2017 training data uses microseconds (35/79 numerical fields differ).
- Confidence, risk_score, severity, and family_hypothesis are uncalibrated prototype triage fields, not confirmed attribution.
- 30-session batch uses operational synthetic profiles (Oct 2026 timestamps); SPEDIA uses 25-day exercise SIEM logs.
- Live auth-only ingestion (--mode live-auth) imputes missing DB/file telemetry to global normal means until DB/file logs connect.