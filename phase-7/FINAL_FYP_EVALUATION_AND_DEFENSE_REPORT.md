# Sentinel-AI — Final 7-Module End-to-End Evaluation & FYP Defense Report

**Project Root:** `D:\Sentinel_AI_Project`  
**Verification Run (UTC):** `2026-12-02T08:35:45Z` (`phase7_e2e_evaluation.json`)  
**Verdict:** `VERIFIED (FYP READY)` — **`17 PASS` | `2 WARN` *(Documented Academic Boundaries)* | `0 FAIL`** (`59.86 s` total end-to-end runtime)

---

## 1. Executive Project Overview (Phases 1–7 Architecture)

Sentinel-AI integrates seven modular layers into a cohesive, security-hardened cybersecurity monitoring, AI detection, and compliance-auditing prototype:

1. **Phase 1 — ELK Foundation & Security Hardening (`phase-1\Sentinel AI\`):** Dockerized Elastic Stack `9.5.2` (`sentinel-elasticsearch`, `sentinel-logstash`, `sentinel-kibana`) secured with PKCS#12/PEM TLS (`http.p12`, `elasticsearch-ca.pem`), enforced `elastic` authentication (`401` on unauthenticated calls), and automated Logstash ingestion.
2. **Phase 2 — AI Datasets & Hybrid Training (`phase-2\sentinel-ai-ml\`):** Python `3.9.13` pipeline producing a 79-feature weighted soft-voting binary hybrid (`RF 0.1 + XGBoost 0.1 + DNN 0.8`, threshold `0.020119`) and a 15-class XGBoost attack-family model.
3. **Phase 3 — Real-Time Network Inference & Alerting (`phase-3\sentinel-ai-inference\`):** Inference API (`port 8000`) and Flow Receiver (`port 8001`) scoring network flows and indexing ECS-formatted alerts into `sentinel-ml-alerts` over verified HTTPS.
4. **Phase 4 — Insider Threat Detection UEBA V3 (`phase-4\`):** Dual-baseline (`per-user + role`) + Isolation Forest risk engine (`0–100`, 4 severity tiers, human-readable trigger reasons), benchmarked chronologically on both real **SPEDIA 2025** SIEM logs (`Zenodo 15495572`) and **Sentinel-AI V3** multi-session operational profiles (`sentinel-insider-alerts`).
5. **Phase 5 — Evidence-Driven Compliance Auditing (`phase-5\`):** Automated + manual 30-control evaluator mapping **NIST CSF 2.0** (19 controls) and **ISO/IEC 27001:2022** (11 controls) across all 5 statuses (`Compliant`, `Partially compliant`, `Non-compliant`, `Insufficient evidence`, `Not applicable`), running as a Docker microservice on `port 8002` (`sentinel-compliance`) and indexing into `sentinel-compliance-*`.
6. **Phase 6 — Unified SOC Dashboard & Executive Reporting (`phase-6\`):** Dockerized web dashboard (`sentinel-dashboard`, `port 8080`) aggregating live ES telemetry across Phases 1–5, generating multi-format executive reports (`PDF`, `HTML`, `Markdown`, `PNG`, `JSON`), and provisioning **`Sentinel-AI Unified Executive Dashboard (Phases 1-5)`** in Kibana.
7. **Phase 7 — Complete End-to-End Evaluation & Verification (`phase-7\`):** Automated cross-phase verification harness (`run_e2e_evaluation.py` + `verify_all_phases.ps1`) auditing container health, TLS/auth/secret hygiene, artifact SHA-256 hashes, live E2E inference, and endpoint responsiveness.

---

## 2. Live 7-Phase End-to-End Verification Scorecard

*(Measured directly from `verify_all_phases.ps1` → `phase7_e2e_evaluation.json`)*

| Phase | Verification Check | Status | Latency | Observed Result |
|---|---|---|---:|---|
| Phase 1 | Docker Containers Healthy (All 5) | **PASS** | `359.95 ms` | `5/5` `(healthy)`: `elasticsearch`, `logstash`, `kibana`, `compliance`, `dashboard` |
| Phase 1 | Elasticsearch Verified HTTPS (CA Cert) | **PASS** | `45.34 ms` | ES `9.5.2` `HTTP 200` using `elasticsearch-ca.pem` |
| Phase 1 | Elasticsearch Auth Enforced (`401` Unauth) | **PASS** | `30.28 ms` | Unauthenticated request strictly rejected (`HTTP 401`) |
| Phase 1 | Kibana API Status | **PASS** | `104.77 ms` | `http://localhost:5601/api/status` → `HTTP 200` |
| Phase 1 | Secret Hygiene (`.gitignore` & Share Zips) | **PASS** | `—` | `.gitignore` blocks `.env`, `*.p12`, `*.key`; `0` secret leaks in share zips |
| Phase 2 | Frozen Model Artifacts & SHA-256 Check | **PASS** | `—` | `6/6` models hashed; Hybrid dev accuracy `99.26%`, FPR `4.40%` |
| Phase 2 | Generalization Boundary Logged | **WARN** | `—` | Documented unseen-day Friday & external Portmap limitations |
| Phase 3 | Standalone 20-Flow Live Inference → ES E2E | **PASS** | `577.75 ms` | `10/10` BENIGN, `10/10` ATTACK, `20/20` retrieved (`API med 487.28 ms`, `E2E med 577.75 ms`) |
| Phase 3 | Live Wi-Fi Exporter Compatibility Gate | **WARN** | `—` | Live CICFlowMeter seconds vs CICIDS microseconds (`35/79` fields differ) |
| Phase 4 | Insider ES Index Health (`sentinel-insider-alerts`) | **PASS** | `4,426.83 ms` | Subprocess cold start + verified ES query: `31` sessions (`15` active alerts) |
| Phase 4 | UEBA Batch Scoring Dry-Run (`30` Sessions) | **PASS** | `8,787.81 ms` | `30/30` scored, `14` alerts triggered (`high: 12`, `medium: 1`, `low: 3`, `none: 14`) |
| Phase 4 | Model Manifest SHA-256 Integrity | **PASS** | `—` | `insider_model_bundle.pkl` SHA-256 verified (`82c453fb428a7b9c...`) |
| Phase 5 | Compliance Container `/health` (`Port 8002`) | **PASS** | `33.08 ms` | `status: ready`, `30` controls loaded |
| Phase 5 | NIST CSF 2.0 + ISO 27001 Dual Audit Endpoint | **PASS** | `52.58 ms` | Assessed `88.5%`, Conservative `39.7%`, Coverage `33.3%` |
| Phase 5 | Live HTML Report & Read-Only Auditor CSV | **PASS** | `41.41 ms` | `GET /report` `HTTP 200`, `manual_evidence.csv` intact |
| Phase 6 | Unified Dashboard Container `/health` (`Port 8080`) | **PASS** | `22.69 ms` | `status: ready`, `es_reachable: true`, `kibana_reachable: true` |
| Phase 6 | Unified `/api/snapshot` Multi-Phase Data | **PASS** | `45.08 ms` | `runtime_mode: docker`, `tls_verified: true`, `175,589` telemetry events |
| Phase 6 | Dashboard UI & PDF/HTML/MD/PNG Routes | **PASS** | `—` | All 5 routes (`/`, `/report/pdf`, `/report/html`, `/report/md`, `/report/chart.png`) `HTTP 200` |
| Phase 6 | Kibana Unified Executive Dashboard | **PASS** | `99.29 ms` | `sentinel-ai-unified-executive-v1` verified with `6` Lens panels |

### Live Indexed Telemetry Counts (Verified in Phase 1 Elasticsearch)
- `sentinel-windows-*`: **`173,523`** events
- `sentinel-ml-alerts`: **`2,037`** events (including fresh replay batch `p3-e2e-bc382e5869`)
- `sentinel-insider-alerts`: **`31`** events (`15` active alerts)
- `sentinel-auth-*`: **`18`** events
- `sentinel-compliance-controls` / `summary`: **`60`** / **`2`** documents (`30` controls + `1` summary per audit run)
- `sentinel-executive-reports`: **`1`** executive snapshot

---

## 3. Consolidated AI & Compliance Evaluation Summary

### Phase 2 — Network Intrusion Hybrid (`CICIDS2017`)
- **Held-Out Dev Split (`17,939` rows — identical-vector-grouped):** Accuracy `99.26%`, Balanced Accuracy `97.80%`, Macro-F1 `0.9866`, Attack Recall `100.0%`, FPR `4.40%` (`TN=2,868`, `FP=132`, `FN=0`, `TP=14,939`).
- **Documented Stress Tests (Kept Honest):**
  - Chronological unseen-day test (July 7 Friday absent from training): `0%` recall (`0.95` threshold); operational leave-one-day-out Friday recall `2.14%`.
  - External `CICDDoS2019` `03-11/Portmap.csv` (`181,894` rows): `0.0113%` recall (`2.59%` accuracy).

### Phase 4 — Insider Threat UEBA V3 (Chronological Zero-Leakage)
| Track | Dataset | Accuracy | Precision | Recall | F1 | FPR | ROC-AUC | PR-AUC |
|---|---|---:|---:|---:|---:|---:|---:|---:|
| **Track A (Real Logs)** | SPEDIA 2025 (`454` held-out hourly user windows) | `92.51%` | `83.08%` | `70.13%` | `0.7606` | `2.92%` | `0.9206` | `0.8254` |
| **Track B (Operational)** | Sentinel-AI V3 (`1,040` held-out sessions, 4 roles) | `97.98%` | `93.43%` | `91.43%` | `0.9242` | `1.00%` | `0.9981` | `0.9872` |
| **Track B (5-Seed Mean)** | Seeds `42, 101, 202, 303, 404` | `—` | `91.37%` | `95.14% ± 4.39%` | `0.9311 ± 0.0151` | `1.42%` | `0.9976` | `—` |

### Phase 5 — Honest Dual-Score Compliance Posture (`30` Controls)
- **Automated Live/Config (`10` controls):** `7 Compliant`, `3 Partially compliant`, `0 Non-compliant` → **Assessed Compliance: `88.5%`** *(NIST CSF `88.9%`, ISO 27001 `87.5%`, DETECT function `100.0%`)*.
- **Unassessed Manual (`20` controls):** Treated conservatively as `0` earned points → **Conservative Readiness: `39.7%`**, **Evidence Coverage: `33.3%`**.
- **Disclaimer:** Academic assessment prototype — organizational, people, and physical controls require human auditor evidence before claiming formal readiness.

---

## 4. Honest Limitations & Future Work

1. **Network Feature Contract Gap:** Python `cicflowmeter` live capture exports duration in seconds instead of CICIDS2017's microseconds (`35/79` numerical fields differ). Future deployment should align on one audited C++/Rust/NFStream flow exporter trained end-to-end on real labeled enterprise captures.
2. **Domain Transfer Limits:** Models trained on synthetic/lab CICIDS flows do not automatically generalize to unseen zero-day families or external datasets without periodic campaign-independent retraining and probability calibration.
3. **Insider Auth-Only Fallback:** When running `--mode live-auth` with authentication logs only, missing database query and file download counts are imputed to normal means; connecting real database audit logs and EDR/DLP file telemetry will unlock full multi-signal UEBA.
4. **Single-Node Elasticsearch Shards:** Historical multi-shard indices default to `number_of_replicas: 1` on a 1-node cluster (`yellow`/`red` status on legacy shards); adding a `replicas: 0` index template and scheduled off-host snapshot backups resolves `A.8.13` and cluster green state.

---

## 5. Self-Check & 5-Minute Viva Demo Walkthrough (How to Verify Yourself)

1. **One-Command Automated Check (Run anytime in PowerShell):**
   ```powershell
   powershell -ExecutionPolicy Bypass -File "D:\Sentinel_AI_Project\verify_all_phases.ps1"
   ```
   Wait ~60 seconds — it verifies all 5 Docker containers, TLS/auth, model hashes, live Phase 3 inference replay, Phase 4 UEBA, Phase 5 compliance, and Phase 6 dashboards, and opens/updates `phase-7\reports\phase7_evaluation_report.html`.
2. **Open the 4 Key Visual Pages in Chrome/Edge:**
   - **Unified SOC Dashboard (Phase 6):** `http://127.0.0.1:8080` *(click through all 5 tabs + **Download Executive PDF**)*
   - **Phase 5 Compliance Report:** `http://127.0.0.1:8002/report`
   - **Kibana Unified Executive Dashboard:** `http://localhost:5601/app/dashboards#/view/sentinel-ai-unified-executive-v1` *(login `elastic` + `.env` password)*
   - **Phase 7 Verification Scorecard:** open `D:\Sentinel_AI_Project\phase-7\reports\phase7_evaluation_report.html`

---

## 6. Viva Defense Q&A Guide (Top 8 Questions)

1. **Why use a weighted hybrid (`RF 0.1 + XGB 0.1 + DNN 0.8`) instead of one model?**  
   Tree ensembles capture sharp feature thresholds while the scaled DNN learns smooth multi-feature correlations; validation-only soft-voting achieved `100%` dev attack recall within the `<= 5%` FPR cap (`4.40%`).
2. **Why does Phase 3 use CICIDS-contract replay instead of claiming live Wi-Fi detection is production-ready?**  
   Our live measurement audit proved a seconds-vs-microseconds mismatch (`35/79` fields) in `cicflowmeter`. Honest engineering documents that boundary rather than hiding miscalibrated live predictions.
3. **How do you prevent false alarms for high-activity roles like `db_admin` in Phase 4?**  
   `DualBaselineTransformer` scores each session against **both** the employee's own historical baseline (`z_user`) and their peer role baseline (`z_role`), so `95` DB queries is `none` for a `db_admin` yet triggers `high` for an `intern`.
4. **Why report Track A (`SPEDIA 2025`, F1 `0.7606`) separately from Track B (`Sentinel-AI V3`, F1 `0.9242`)?**  
   SPEDIA provides external validity on real noisy SIEM/auditd exercise logs (`2.92%` FPR vs `17.77%` rules-only), while V3 validates all 10 roadmap features end-to-end with `0%` train-test leakage.
5. **Why does Phase 5 report BOTH Assessed Compliance (`88.5%`) and Conservative Readiness (`39.7%`)?**  
   Reporting only `88.5%` hides the `20` unverified manual controls. Dual scoring gives management honest visibility into automated posture *and* missing auditor evidence (`33.3%` coverage).
6. **How is the ELK stack secured against unauthenticated access or snooping?**  
   Elasticsearch enforces HTTPS via `http.p12` + CA verification (`elasticsearch-ca.pem`, `verify=False` never used) and rejects unauthenticated requests (`HTTP 401`), while secrets stay inside `.env` (`.gitignore` protected).
7. **Why did `phase-2` use Python `3.9.13` everywhere?**  
   Preserves binary/pickle compatibility for `numpy==1.23.5`, `scikit-learn==1.6.1`, `tensorflow==2.10.1`, and `joblib==1.5.3` across Phases 2–7 without `numpy._core` serialization errors.
8. **How do Phases 1–7 fit into a real SOC workflow?**  
   Phase 1 ingests & stores telemetry → Phases 2/3 score network flows → Phase 4 detects behavioral insider risks → Phase 5 continuously verifies technical controls → Phase 6 presents executive posture + PDF/Kibana views → Phase 7 automates end-to-end health & integrity regression checks.
