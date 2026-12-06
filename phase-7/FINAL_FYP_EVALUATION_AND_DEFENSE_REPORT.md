# Sentinel-AI — Final 7-Module End-to-End Evaluation & FYP Defense Report

**Project Root:** `D:\Sentinel_AI_Project`  
**Verification Run (UTC):** `2026-12-06T14:31:49Z` (`phase7_e2e_evaluation.json`; archived as `reports\history\phase7_e2e_20261206T143020Z_VERIFIED.json`) — after the Beats/Kibana TLS fix  
**Verdict:** `VERIFIED (FYP READY)` — **`18 PASS` | `2 WARN` *(Documented Academic Boundaries)* | `0 FAIL`** (`88.94 s` total end-to-end runtime; frozen-model SHA-256 `7/7` match pinned values)

---

## 1. Executive Project Overview (Phases 1–7 Architecture)

Sentinel-AI integrates seven modular layers into a cohesive, security-hardened cybersecurity monitoring, AI detection, and compliance-auditing prototype:

1. **Phase 1 — ELK Foundation & Security Hardening (`phase-1\Sentinel AI\`):** Dockerized Elastic Stack `9.5.2` (`sentinel-elasticsearch`, `sentinel-logstash`, `sentinel-kibana`) secured with PKCS#12/PEM TLS on all four hops (Elasticsearch HTTPS, Logstash → ES, Winlogbeat → Logstash Beats `5044`, Kibana HTTPS `5601`; one CA, `elasticsearch-ca.pem`), enforced `elastic` authentication (`401` on unauthenticated calls), and automated Logstash ingestion.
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
| Phase 1 | Docker Containers Healthy (All 5) | **PASS** | `396.68 ms` | `5/5` `(healthy)`: `elasticsearch`, `logstash`, `kibana`, `compliance`, `dashboard` |
| Phase 1 | Elasticsearch Verified HTTPS (CA Cert) | **PASS** | `18.93 ms` | ES `9.5.2` `HTTP 200` using `elasticsearch-ca.pem` |
| Phase 1 | Elasticsearch Auth Enforced (`401` Unauth) | **PASS** | `19.47 ms` | Unauthenticated request strictly rejected (`HTTP 401`) |
| Phase 1 | Kibana API Status | **PASS** | `86.64 ms` | `https://localhost:5601/api/status` (CA-verified) → `HTTP 200` |
| Phase 1 | Secret Hygiene (`.gitignore` & Share Zips) | **PASS** | `—` | `.gitignore` blocks `.env`, `*.p12`, `*.key`; `0` secret leaks in share zips |
| Phase 2 | Frozen Model Artifacts & SHA-256 Check | **PASS** | `—` | `6/6` artifacts match pinned SHA-256 (`phase-7\config\expected_hashes.json`); Hybrid dev accuracy `99.26%`, FPR `4.40%` |
| Phase 2 | Generalization Boundary Logged | **WARN** | `—` | Documented unseen-day Friday (`0%` / `2.14%` recall) & external Portmap (`0.0113%` recall) limitations |
| Phase 3 | Standalone 20-Flow Live Inference → ES E2E | **PASS** | `659.97 ms` | `10/10` BENIGN, `10/10` ATTACK, `20/20` retrieved (batch `p3-e2e-2070ffec14`, `API med 532.95 ms`, `E2E med 659.97 ms`) |
| Phase 3 | Live Wi-Fi Exporter Compatibility Gate | **WARN** | `—` | Live CICFlowMeter seconds vs CICIDS microseconds (`35/79` fields differ) |
| Phase 4 | Insider ES Index Health (`sentinel-insider-alerts`) | **PASS** | `8,850.14 ms` | Subprocess cold start + verified ES query: `50` documents |
| Phase 4 | UEBA Batch Scoring Dry-Run (`30` Sessions) | **PASS** | `11,576.30 ms` | `30/30` scored, `14` alerts triggered (unchanged) |
| Phase 4 | Model Manifest SHA-256 Integrity | **PASS** | `—` | `insider_model_bundle.pkl` matches manifest **and** pinned SHA-256 (`82c453fb428a7b9c...`) |
| Phase 5 | Compliance Container `/health` (`Port 8002`) | **PASS** | `16.13 ms` | `status: ready`, `30` controls loaded |
| Phase 5 | NIST CSF 2.0 + ISO 27001 Dual Audit Endpoint | **PASS** | `20.22 ms` | Assessed `78.9%`, Conservative `78.9%`, Coverage `100.0%` |
| Phase 5 | Live HTML Report & Read-Only Auditor CSV | **PASS** | `18.67 ms` | `GET /report` `HTTP 200`, `manual_evidence.csv` intact |
| Phase 6 | Unified Dashboard Container `/health` (`Port 8080`) | **PASS** | `12.84 ms` | `status: ready`, `es_reachable: true`, `kibana_reachable: true` |
| Phase 6 | Unified `/api/snapshot` Multi-Phase Data | **PASS** | `17.99 ms` | `runtime_mode: docker`, `220,891` telemetry events |
| Phase 6 | Dashboard UI & PDF/HTML/MD/PNG Routes | **PASS** | `—` | All 5 routes (`/`, `/report/pdf`, `/report/html`, `/report/md`, `/report/chart.png`) `HTTP 200` |
| Phase 6 | Kibana Unified Executive Dashboard | **PASS** | `131.75 ms` | `sentinel-ai-unified-executive-v1` verified with `6` Lens panels (over HTTPS) |
| Phase 6 | Live Local CNI Host Connected (`DESKTOP-839O98J`) | **PASS** | `65.04 ms` | `45,039` Winlogbeat events (`Security`, `System`, `Windows PowerShell`, `Application`); `19` live UEBA sessions |

### Live Indexed Telemetry Counts (Verified in Phase 1 Elasticsearch, 2026-12-06 run)
- `sentinel-windows-*`: **`218,562`** events (now shipped Winlogbeat → Logstash over CA-verified TLS)
- `sentinel-ml-alerts`: **`2,257`** events (including fresh replay batch `p3-e2e-2070ffec14`)
- `sentinel-insider-alerts`: **`50`** documents
- `sentinel-auth-*`: **`22`** events
- `sentinel-compliance-controls` / `summary`: **`180`** / **`6`** documents (`30` controls + `1` summary per audit run)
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
- **Overall (`29` applicable, `29` assessed):** **Assessed Compliance `78.9%`**, **Conservative Readiness `78.9%`**, **Evidence Coverage `100.0%`** *(NIST CSF 2.0 `77.5%`, ISO/IEC 27001:2022 `82.4%`)*; band `MODERATE — Remediation Needed`.
- **Status counts:** `17 Compliant`, `11 Partially compliant`, `1 Non-compliant` (`PR.AA-03` MFA), `1 Not applicable`, `0 Insufficient evidence`. Sources: `8` automated-live, `2` automated-config, `20` manual-auditor.
- **`A.8.20` history (kept honest):** earlier on 2026-12-06 the new per-hop probe marked `A.8.20` `Partially compliant` (overall `76.3%`, ISO `73.5%`) because Winlogbeat → Logstash Beats (`5044`) and Kibana (`5601`) were plaintext. After TLS was enabled on both hops, `A.8.20` is **`Compliant`**: all 4 hops are encrypted, and the Beats and Kibana hops count only when a live CA-verified TLS connection succeeds (not a config string match).
- **Evidence integrity:** `20/20` manual rows have a verified evidence file (SHA-256 recorded), `0` capped by an automated probe. Manual rows are self-attested by the FYP team, not a third-party audit.
- **Disclaimer:** Academic assessment prototype — not an official NIST CSF 2.0 or ISO/IEC 27001:2022 certification.

### Phase 6 — Dual SOC Scoring (Security Posture vs Operational Health)
- **Security Posture:** **`66.2/100`, Grade `C`**, risk `HIGH` (raw weighted `71.2` − `5.0` MFA penalty for `PR.AA-03`). **Operational Health:** **`100.0/100`**.
- **Pillars:** Platform & Live CNI Telemetry `100.0`, Network AI Defense `73.1`, Insider Threat UEBA `37.0`, Compliance & Governance `78.9`.
- **Sensitivity (±20% on each constant):** `63.4`–`68.9`; the grade can move between `C` and `D`, so it is **not stable** to constant choice. Most influential: `ins_high_cap`, `w_insider`.
- **Triage integrity:** closing an alert requires an analyst name + justification of at least `10` characters (`HTTP 400` otherwise); every change is appended to `alert_triage_audit.jsonl`; unjustified closures do not reduce the score.
- **Unknown pillars:** if Elasticsearch is unreachable, unknown pillars are excluded rather than scored as zero, and `score_completeness_pct` is shown.
- **MITRE ATT&CK:** analyst-defined mapping (`sentinel-attack-map-1.0`), not vendor-validated. `130` network alert documents + `21/21` insider alerts tagged, `14` techniques across `10` tactics — network `T1499.002`, `T1498`, `T1110.001`, `T1190`, `T1046` (direct), `T1071.001`, `T1204.002` (approximate); insider `T1078` (approximate), `T1213`, `T1005`, `T1048`, `T1021`, `T1110`, `T1059.001`. Shown in the new **MITRE ATT&CK** dashboard tab.

### Platform Hardening & Engineering Evidence (2026-12-06)
- **Least-privilege service accounts:** each component uses its own Elasticsearch account (`sentinel_logstash_writer`, `sentinel_ml_writer`, `sentinel_ueba_writer`, `sentinel_compliance`, `sentinel_dashboard_reader`, `sentinel_report_writer`); `elastic` is kept for admin scripts (Kibana provisioning, the Phase 7 harness, snapshots). `scripts\test_least_privilege.py` → **PASS** for all 6 accounts (none superuser; must-have / must-not-have privileges confirmed with `_has_privileges`), and the read-only dashboard account's write attempt returns **HTTP 403**. Verify after the switch: **`18 PASS / 2 WARN / 0 FAIL`**, dry run `30/14` (`phase7_e2e_20261206T152002Z_VERIFIED.json`). `PR.AA-05` / `A.8.5` evidence now names the audit identity (`sentinel_compliance`, not superuser); their status was already `Compliant` and did not change.
- **Measured latency** (`phase-7\src\measure_latency.py`, single Windows host, `latency_20261206T144504Z.json`): Phase 3 API inference median `510.9 ms` / p95 `640.2 ms` (n=20); flow → ES indexed median `586.3 ms` / p95 `741.8 ms` (n=20; ES indexing overhead median `80.3 ms`); Phase 4 30-session dry run median `8,487 ms` incl. Python start-up (n=5, all `30/14`); dashboard live-refresh snapshot median `7,008 ms` / p95 `13,086 ms`, cached `26.1 ms` (n=20).
- **Unit tests & CI:** `38` offline unit tests in `tests\` (MITRE mapping copies identical + key mappings, compliance evidence verification & precedence/capping, posture formula incl. unknown-pillar renormalisation, sensitivity, triage justification & audit log) — `Ran 38 tests … OK` locally; `.github\workflows\ci.yml` runs them on push / pull request (Python 3.11).
- **Elasticsearch snapshots:** filesystem repository `sentinel_fs` (`path.repo`, bind-mounted `es-snapshots\`); snapshot `sentinel-20261206t150531z` = `SUCCESS`, `147` indices, `147/147` shards, `0` failures, `328.5 MB`; renamed-index restore test matched (`6 = 6` docs) and only the renamed copy was deleted. Repeat with `scripts\es_snapshot.ps1`.
- **Index health:** `147/147` `sentinel-*` indices green (live `_cat/indices`, 2026-12-06).

---

## 4. Honest Limitations & Future Work

1. **Network Feature Contract Gap:** Python `cicflowmeter` live capture exports duration in seconds instead of CICIDS2017's microseconds (`35/79` numerical fields differ). Future deployment should align on one audited C++/Rust/NFStream flow exporter trained end-to-end on real labeled enterprise captures.
2. **Domain Transfer Limits:** Models trained on synthetic/lab CICIDS flows do not automatically generalize to unseen zero-day families or external datasets without periodic campaign-independent retraining and probability calibration.
3. **Insider Auth-Only Fallback:** When running `--mode live-auth` with authentication logs only, missing database query and file download counts are imputed to normal means; connecting real database audit logs and EDR/DLP file telemetry will unlock full multi-signal UEBA.
4. **Private CA, server-side TLS only:** all four ELK hops now use TLS from one project CA (`elasticsearch-ca.pem`, no CRL). Beats uses server authentication only (no client certificates / mTLS), browsers warn until the CA is imported into Windows trusted roots, and Windows `curl.exe` needs `--ssl-revoke-best-effort --cacert`.
5. **Posture Constant Sensitivity:** A ±20% change in posture constants moves the score within `63.4`–`68.9` and can flip the grade between `C` and `D`.
6. **Remaining hardening gaps:** the Phase 5/6 containers still mount the whole `phase-1` folder (including `.env`) read-only, the triage API is not yet authenticated, snapshots stay on the same disk until copied off-host, and the dashboard cannot answer its 5 s healthcheck during back-to-back live refreshes.
7. **Single-Node Elasticsearch Shards:** Historical multi-shard indices default to `number_of_replicas: 1` on a 1-node cluster (`yellow`/`red` status on legacy shards); adding a `replicas: 0` index template and scheduled off-host snapshot backups resolves `A.8.13` and cluster green state.

---

## 5. Self-Check & 5-Minute Viva Demo Walkthrough (How to Verify Yourself)

1. **One-Command Automated Check (Run anytime in PowerShell):**
   ```powershell
   powershell -ExecutionPolicy Bypass -File "D:\Sentinel_AI_Project\verify_all_phases.ps1"
   ```
   Wait ~60 seconds — it verifies all 5 Docker containers, TLS/auth, model hashes, live Phase 3 inference replay, Phase 4 UEBA, Phase 5 compliance, and Phase 6 dashboards, and opens/updates `phase-7\reports\phase7_evaluation_report.html`.
2. **Open the 4 Key Visual Pages in Chrome/Edge:**
   - **Unified SOC Dashboard (Phase 6):** `http://127.0.0.1:8080` *(click through all 7 tabs, including **MITRE ATT&CK**, + **Download Executive PDF**)*
   - **Phase 5 Compliance Report:** `http://127.0.0.1:8002/report`
   - **Kibana Unified Executive Dashboard:** `https://localhost:5601/app/dashboards#/view/sentinel-ai-unified-executive-v1` *(login `elastic` + `.env` password; import `elasticsearch-ca.pem` into Windows trusted roots to avoid the browser warning)*
   - **Phase 7 Verification Scorecard:** open `D:\Sentinel_AI_Project\phase-7\reports\phase7_evaluation_report.html`

---

## 6. Viva Defense Q&A Guide (Top 12 Questions)

1. **Why use a weighted hybrid (`RF 0.1 + XGB 0.1 + DNN 0.8`) instead of one model?**  
   Tree ensembles capture sharp feature thresholds while the scaled DNN learns smooth multi-feature correlations; validation-only soft-voting achieved `100%` dev attack recall within the `<= 5%` FPR cap (`4.40%`).
2. **Why does Phase 3 use CICIDS-contract replay instead of claiming live Wi-Fi detection is production-ready?**  
   Our live measurement audit proved a seconds-vs-microseconds mismatch (`35/79` fields) in `cicflowmeter`. Honest engineering documents that boundary rather than hiding miscalibrated live predictions.
3. **How do you prevent false alarms for high-activity roles like `db_admin` in Phase 4?**  
   `DualBaselineTransformer` scores each session against **both** the employee's own historical baseline (`z_user`) and their peer role baseline (`z_role`), so `95` DB queries is `none` for a `db_admin` yet triggers `high` for an `intern`.
4. **Why report Track A (`SPEDIA 2025`, F1 `0.7606`) separately from Track B (`Sentinel-AI V3`, F1 `0.9242`)?**  
   SPEDIA provides external validity on real noisy SIEM/auditd exercise logs (`2.92%` FPR vs `17.77%` rules-only), while V3 validates all 10 roadmap features end-to-end with `0%` train-test leakage.
5. **Why does Phase 5 report BOTH Assessed Compliance and Conservative Readiness, and why did the score dip to `76.3%` and come back to `78.9%`?**  
   Conservative Readiness counts any control without evidence as `0`, so it exposes missing auditor evidence. Now all `20` manual rows link to a SHA-256-verified evidence file (`100%` coverage), so both scores are `78.9%`. The per-hop `A.8.20` check first exposed plaintext Beats `5044` and Kibana `5601` (dip to `76.3%`); we then enabled CA-verified TLS on both hops, and the probe now confirms them with live TLS connections, so `A.8.20` is `Compliant` again on real evidence. Manual rows are self-attested by the team, and this is not an official certification.
6. **How is the ELK stack secured against unauthenticated access or snooping?**  
   Elasticsearch enforces HTTPS via `http.p12` + CA verification (`elasticsearch-ca.pem`, `verify=False` never used) and rejects unauthenticated requests (`HTTP 401`); Logstash → ES, Winlogbeat → Logstash (`5044`, `verification_mode: full`) and Kibana (`5601`, HTTPS only) are also TLS-encrypted with the same CA, while secrets stay inside `.env` (`.gitignore` protected).
7. **Why did `phase-2` use Python `3.9.13` everywhere?**  
   Preserves binary/pickle compatibility for `numpy==1.23.5`, `scikit-learn==1.6.1`, `tensorflow==2.10.1`, and `joblib==1.5.3` across Phases 2–7 without `numpy._core` serialization errors.
8. **How do Phases 1–7 fit into a real SOC workflow?**  
   Phase 1 ingests & stores telemetry → Phases 2/3 score network flows → Phase 4 detects behavioral insider risks → Phase 5 continuously verifies technical controls → Phase 6 presents executive posture + PDF/Kibana views → Phase 7 automates end-to-end health & integrity regression checks.
9. **Why not use the `elastic` superuser everywhere?**  
   Least privilege limits the damage if one component or its credential is compromised. Each service account has only the index privileges its code needs; we test this with `_has_privileges` and a real write attempt by the read-only dashboard account, which Elasticsearch rejects with `HTTP 403`.
10. **How fast is detection end to end?**  
   On our single workstation, a flow goes from the receiver through the API to an acknowledged Elasticsearch document in a median `586.3 ms` (p95 `741.8 ms`, n=20); model inference is `510.9 ms` of that. These are lab numbers for one host, not a throughput claim.
11. **How do you know the scoring logic is correct and stays correct?**  
   `38` unit tests pin the compliance precedence rules, posture formula, sensitivity analysis, triage rules and MITRE mapping, and GitHub Actions runs them on every push; the live stack is checked separately by `verify_all_phases.ps1`.
12. **How would you recover from data loss?**  
   Elasticsearch snapshots of all `sentinel-*` indices go to a registered filesystem repository; the first snapshot succeeded for `147/147` shards and a restore to a renamed index reproduced the same document count. Copying the snapshot folder off-host is the remaining manual step.
