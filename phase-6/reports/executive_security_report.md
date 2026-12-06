# Sentinel-AI Unified Executive Security & Compliance Report

- **Generated (UTC):** `2026-12-06T15:21:40.506403+00:00`
- **Runtime Mode:** `host`
- **Security Posture Score (As-a-Whole):** **`66.2/100` (Grade `C`, Risk `HIGH` — Moderate — Active Threats / Gaps)**
- **System Operational Health:** **`100.0/100`** | **Penalty Points:** `-5.0`
- **Formula:** `(0.20*Platform + 0.25*NetworkAI + 0.25*InsiderUEBA + 0.30*Compliance) / sum(weights of available pillars) - Penalties`
- **Posture Band:** `MODERATE — Remediation Needed`
- **TLS Verification:** `True` (`elasticsearch-ca.pem`)

## 1. Cross-Module Status & Data Provenance

| Module | Status | Observed Metric | Data Provenance |
|---|---|---|---|
| Phase 1: ELK Telemetry Foundation | Operational | 222,453 events indexed | ES 9.5.2 | HTTPS Verified | LIVE_ELK |
| Phase 2: AI Models & Calibration | Prototype (Limited Generalization) | 79 features | Hybrid dev accuracy 99.26% | OFFLINE_EVAL |
| Phase 3: Real-Time Network Inference | Live Verified (Replay) | 2,417 flows indexed | 335 ATTACK alerts | LIVE_ELK (471 tagged replay/test flows) |
| Phase 4: Insider Threat UEBA V3 | Operational (SPEDIA + V3) | 50 sessions | 21 active alerts | SPEDIA AUC 0.9206 | LIVE_ELK (30 synthetic + live auth) |
| Phase 5: Automated Compliance Audit | Full Prototype Evidence | Assessed 78.9% | Conservative 78.9% | Coverage 100.0% | 10 Automated + 20 Manual |

## 2. Live Telemetry Counts (Phase 1 Elasticsearch)

- `sentinel-windows-*`: **219,960**
- `sentinel-ml-alerts`: **2,417** (`ATTACK`: **335**, `BENIGN`: **2,082**, Replay `test_run=true`: **471**)
- `sentinel-insider-alerts`: **50** (`active alerts`: **21**)
- `sentinel-auth-*`: **26**

## 3. Compliance Metrics (Phase 5)

- **Assessed Compliance %:** `78.9%` *(assessed controls only)*
- **Conservative Readiness %:** `78.9%` *(treats 20 `Insufficient evidence` controls as unverified)*
- **Evidence Coverage %:** `100.0%` *(29 / 29 controls)*

## 4. Top Risky Insider Sessions (Phase 4)

| User | Sessions | Alerts | Max Risk | Avg Risk |
|---|---:|---:|---:|---:|
| `EMP_0008` | 3 | 2 | 100.0 | 53.14 |
| `EMP_0012` | 1 | 1 | 100.0 | 100.0 |
| `EMP_0045` | 1 | 1 | 100.0 | 100.0 |
| `EMP_0046` | 1 | 1 | 100.0 | 100.0 |
| `EMP_0061` | 1 | 1 | 100.0 | 100.0 |
| `EMP_0063` | 2 | 1 | 100.0 | 51.78 |
| `EMP_0001` | 1 | 1 | 99.17 | 99.17 |
| `EMP_0032` | 1 | 1 | 98.69 | 98.69 |

## 5. Priority Recommendations

- **[HIGH] Phase 5 Governance & Compliance:** Evidence Coverage is 100.0%! Priority remediation: enable IdP MFA (PR.AA-03 Non-compliant) and close 11 Partially compliant controls.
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