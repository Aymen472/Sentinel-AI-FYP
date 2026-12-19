# Sentinel-AI — Final 7-Module End-to-End Evaluation & FYP Defense Report

**Project Root:** `D:\Sentinel_AI_Project`  
**Latest Verification Run (UTC):** `2026-12-19T16:57:27Z` (`phase7_e2e_evaluation.json`)  
**Verdict:** `VERIFIED (FYP READY)` — **`18 PASS` | `2 WARN` *(Documented Academic Boundaries)* | `0 FAIL`** (`229.91 s` total runtime; frozen-model SHA-256 `7/7` match pinned values; ES cluster `green`)  
**Current headline numbers:** Security Posture `89.4/100`, grade `A`, risk `MODERATE`; Operational Health `100.0`; Compliance `86.8%` (NIST `86.2%`, ISO `88.2%`); see §0.  
*Earlier verification history:* every 2026-12-06 run (Beats/Kibana TLS fix, L1–L4 hardening, L5 web MFA, L6 research) was also `18 PASS` | `2 WARN` | `0 FAIL`; the runs are archived in `reports\history\` (for example `phase7_e2e_20261206T143020Z_VERIFIED.json` and `phase7_e2e_20261206T171528Z_VERIFIED.json`). The numbers of those runs are kept in §3–§6 with their dates.

---

## 0. Current Verified State (2026-12-19): read this first

*Every number below is copied from the named file. Sections 1–6 below were written over several weeks and keep their dates; where a later number replaces an older one, this section wins. The frozen Phase 2 and Phase 4 models are unchanged (SHA-256 `7/7` match the pinned values) and `--mode batch --dry-run` is still `30` scored / `14` alerts. This is an academic prototype assessment, **not** an official NIST CSF 2.0 or ISO/IEC 27001:2022 certification.*

### Headline numbers

| Area | Current value | Source |
|---|---|---|
| Phase 7 verification | `VERIFIED (FYP READY)`: **`18 PASS` / `2 WARN` / `0 FAIL`**, `5/5` core containers healthy, ES cluster `green` | `phase-7\reports\phase7_e2e_evaluation.json` |
| Overall SOC Security Posture | **`89.4/100`, grade `A`**, risk `MODERATE`, `0` penalty points; ±20% sensitivity on every constant: `88.7`–`90.2`, grade `A` throughout | `phase-6\reports\executive_summary.json` |
| Posture pillars | Platform `100.0`, Network AI Defense `85.0`, Insider UEBA `88.5`, Compliance `86.8` | same |
| Operational Health | `100.0/100` | same |
| Phase 5 compliance | **`86.8%`** assessed = conservative (NIST CSF 2.0 `86.2%`, ISO/IEC 27001:2022 `88.2%`), evidence coverage `100%`; `20` Compliant / `9` Partially / `0` Non-compliant / `1` N/A | `phase-5\reports\compliance_summary.json` |
| Phase 2 frozen v4 (deployed) | dev split accuracy `99.26%`, FPR `4.40%`; unseen-day Friday `0%` / `2.14%` recall; CICDDoS2019 Portmap `0.0113%` recall (**unchanged limits**) | `phase-7\reports\phase7_e2e_evaluation.json` |
| Phase 2 research v11 (final, not deployed) | unseen attack families **`98.4 ± 0.4%`** detected at `0.99%` benign FPR over 5 row splits; Patator `88.9 ± 9.1%`, Botnet `87.2 ± 12.7%`; same capture only | `phase-2\sentinel-ai-ml\runs\generalisation_v11_multisplit\` |
| Phase 3 replay E2E (CICIDS contract) | `10/10` benign, `10/10` attack, `20/20` in ES; API median `259.83 ms`, flow → ES median `477.38 ms` (p95 `1,372.9 ms`) in the latest run; `140`–`299 ms` flow → ES median in the 11 earlier runs after batch scoring | `phase-7\reports\phase7_e2e_evaluation.json` |
| Phase 3 throughput (one laptop, i5-8265U) | API, 1 client: `1.5` → **`12.5` flows/s**, median `668.5` → `78.1 ms` after batch scoring; API, 32 clients `87.1` flows/s; receiver with ES writes, 4 clients `1.17` → `9.79` flows/s; bulk `POST /flows` (100 per request) with ES writes `35.3` flows/s | `phase-7\reports\throughput_20261219T054150Z_before.json`, `…055003Z_after.json` |
| Phase 4 frozen UEBA V3 | SPEDIA 2025 F1 `0.7606` (row CI `0.676`–`0.833`; **per-user block CI `0.541`–`0.913`**, only `11` users), FPR `2.92%`, AUC `0.9206`; V3 F1 `0.9242` (block CI `0.891`–`0.955`, `100` users), AUC `0.9981` | `phase-4\reports\bootstrap_ci.json` |
| Phase 4 live Windows rules v2 | false alerts `83/163` → **`1/148`** normal user-hours, `5/5` test-attack hours still caught; OTRF attack datasets `3/9` → `7/9`; live operator re-test `4/4` | `phase-4\research\live_rules_v2\REPORT.md`, `phase-4\research\live_session_20261216\REPORT.md` |
| Phase 4 research, CERT r4.2 v4 (not deployed) | ROC AUC `0.994` [0.987, 0.999], PR AUC `0.670`, recall `82.1%` at `0.58%` FPR on held-out users and later months; unseen scenario 2: `0/10` | `phase-4\research\cert_r42_v4\REPORT.md` |
| Real-time alerting | alert → dashboard client median **`113 ms`** (p95 `163 ms`), `n=10` | `phase-7\reports\sse_latency_20261213T145654Z.json` |
| Kibana detection rules | **`15`** Sentinel-AI rules (5 added 2026-12-19: attack tool, audit log cleared, audit policy changed, new service, off-hours logon) | `phase-1\Sentinel AI\kibana\detection-rules\` |
| Backup and restore | daily snapshot `159/159` shards, OneDrive copy SHA-256 `3976/3976`; restore drill `159/159` indices, `654,789` documents, integrity gate `3783/3783` files before restore | `phase-5\docs\evidence\backup_status.json`, `restore_drill.json` |
| Vulnerability scan | Trivy on `7` container images + `12` dependency files; critical findings `69` → `24` after new pinned base images (`0` in the project-built images); `ID.RA-01` stays `Partially compliant` | `phase-5\docs\evidence\vulnerability_scan.json` |
| AI / LLM layer | see *AI and LLM layer* below | `phase-6\reports\` |
| CNI / ICS check | frozen v4 on public Modbus/TCP captures: **not usable** (threshold as deployed: `99.0%` false alerts; threshold re-set on attack-free captures: `6/20` attacks at `0.29%` FPR) | `docs\CNI_ICS_SCOPE.md`, `phase-3\sentinel-ai-inference\reports\ics_modbus_zero_shot.json` |

**Why the posture rose from `71.5` (C) to `89.4` (A).** Three things happened, and only some of them are better detection:
1. **Scoring correction:** replayed CICIDS2017 flows and the 30 synthetic `EMP_` sessions are shown but no longer scored; every live alert counts. This alone moved posture `71.5` → `81.8`. It is a correction of what the score measures, **not** a better detector.
2. **Real fixes:** live insider rules v2 (false alerts `83/163` → `1/148`), automatic 10-minute live insider scoring, and justified closure of the 16 Dec test alerts moved Insider to `88.5`.
3. **Real controls:** scheduled verified backups, a restore drill, an integrity gate and an asset register moved compliance `79.8%` → `86.8%`.

Network is `85.0`, not `100`, because the last **live** capture is older than 7 days (`−15`). The lab attack test with a second device (scheduled next week) gives a fresh capture.

### AI and LLM layer (Phase 6)

| Feature | Model | Data path | Measured |
|---|---|---|---|
| **Ask Sentinel** chat + **Investigate** agent | Google Gemini (`gemini-3.8-flash`, switches to `gemini-3.5-flash-lite` after `20 s`); local Ollama `qwen2.5:1.5b` when no key or the free quota is used up | fixed **read-only** Elasticsearch tools; user names and IPs masked before any cloud call; counts and numbers are worded by code, not the model | Gemini: `12`-question smoke check with a real key only, **not an accuracy score**. Question routing: `82` questions, `30` → `79` correct on the first run of the new router (development check, same author) |
| Alert explainer (Explain button) | local Ollama `qwen2.5:1.5b`, CPU only | local only | `50` alerts: `0%` answers with an unsupported IP, event ID or number; median `31.7 s` (`phase-6\reports\ai_evaluation.md`) |
| Compliance RAG | BM25 over Phase 5 audit results, policies, evidence and the official NIST CSF 2.0 text (ISO 27001 titles only) | local only | `30` questions, top-3 hit `63.3%` → **`96.7%`**, MRR `0.617` → `0.883` (`phase-6\reports\rag_evaluation.json`) |
| PDF assessment report AI section | local Ollama | local only | generated with every report |

- The Gemini key lives only in the git-ignored `phase-6\.env.gemini`; set or replace it with `scripts\set_gemini_key.ps1`. `SENTINEL_CHAT_PROVIDER=local` turns every cloud call off.
- **Honest caveat:** on Gemini's free tier Google may use submitted prompts to improve its products. Names and IPs are masked, but event text still leaves the PC. Alert explanations and the PDF report never use the cloud.

### Still open (honest limitations; full list in §4)

- **Network generalisation:** frozen v4 still fails on unseen days and other datasets (Friday, Portmap, UNSW-NB15). v11 fixes unseen families **inside** CICIDS2017 only, and is research, not deployed.
- **Port-number shortcut:** SHAP shows port features as the top reason in `62.7%` of explained alerts.
- **Live exporter (Phase 3 WARN):** the official Java CICFlowMeter now matches CICIDS2017 verdicts on the full Friday pcap (`100%` of `41,224` matched rows) but only `24/79` features are equal, and a 1-minute benign home Wi-Fi capture alerted on `216/457` flows. The live Wi-Fi path is not presented as production-ready.
- **Insider rules v2** were designed and tested on this one PC's data; CERT r4.2 is synthetic; slow exfiltration (scenario 2) is not detected.
- **MFA (`PR.AA-03`)** covers web access to the dashboard and Kibana only; the ES API, Windows logon and loopback access are not behind MFA.
- **SOAR-lite** recommends containment but never executes it. **ICS/OT** protocols are out of scope.

### Scheduled and future work

- **Scheduled next week:** lab live attack test with group members (port scan, brute force, DoS from a second device; runbook `docs\LAB_ATTACK_TEST_RUNBOOK.md`).
- **Future work (needs the owner's own action):** BitLocker on the host, a Windows minimum password length policy, and email alerts plus a heartbeat (Gmail App Password and a healthchecks.io URL). The email notifier and heartbeat code already run in dry-run mode.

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

*(Measured directly from `verify_all_phases.ps1` → `phase7_e2e_evaluation.json`, run `2026-12-19T16:57:27Z`. Every timed check was slower in this run than in the `11:51 UTC` run, so latencies depend on how busy this one laptop is: the Phase 3 flow → ES median was `477 ms` here and `140`–`299 ms` in the 11 earlier runs after batch scoring was added on 2026-12-19, against ~`660 ms` on 2026-12-06 (all runs in `reports\history\`). The frozen models are unchanged.)*

| Phase | Verification Check | Status | Latency | Observed Result |
|---|---|---|---:|---|
| Phase 1 | Docker Containers Healthy (All 5) | **PASS** | `1,025.50 ms` | healthy=5/5 (elasticsearch, logstash, kibana, compliance, dashboard); authelia and mfa-proxy also up |
| Phase 1 | Elasticsearch Verified HTTPS (CA Cert) | **PASS** | `78.10 ms` | ES 9.5.2 HTTP 200 |
| Phase 1 | Elasticsearch Auth Enforced (401 Unauth) | **PASS** | `54.87 ms` | Unauthenticated HTTP=401 |
| Phase 1 | Kibana API Status | **PASS** | `2,724.72 ms` | HTTP 200 |
| Phase 1 | Secret Hygiene (.gitignore & Share Zips) | **PASS** | — | .gitignore_protected=True, zip_secret_leaks=0 |
| Phase 2 | Frozen Model Artifacts & SHA-256 Check | **PASS** | — | 6/6 artifacts match pinned SHA-256; dev_acc=99.26%, fpr=4.4% |
| Phase 2 | Generalization Boundary Logged (Honest Scope) | **WARN** | — | Dev split passes; unseen-day Friday recall (0% / 2.14%) and CICDDoS2019 Portmap (0.0113% recall) remain documented limitations. |
| Phase 3 | Standalone 20-Flow Live Inference -> ES E2E | **PASS** | `477.38 ms` | batch=p3-e2e-677c0e1cc0, benign=10/10, attack=10/10, ES retrieved=20/20, API med=259.83ms, E2E med=477.38ms |
| Phase 3 | Live Wi-Fi Exporter Compatibility Gate | **WARN** | — | Live CICFlowMeter exports seconds vs CICIDS microseconds (35/79 features differ); validated path uses CICIDS-contract flows. |
| Phase 4 | Insider ES Index Health (sentinel-insider-alerts) | **PASS** | `8,133.21 ms` | index=sentinel-insider-alerts, doc_count=70 |
| Phase 4 | UEBA Batch Scoring Dry-Run (30 Sessions) | **PASS** | `19,281.90 ms` | scored=30, alerts=14 |
| Phase 4 | Model Manifest SHA-256 Integrity | **PASS** | — | bundle_sha256_match(manifest+pinned)=True (82c453fb428a7b9c...) |
| Phase 5 | Compliance Container /health (Port 8002) | **PASS** | `105.95 ms` | status=ready, controls=30 |
| Phase 5 | NIST CSF 2.0 + ISO 27001 Dual Audit Endpoint | **PASS** | `378.92 ms` | assessed=86.8%, conservative=86.8%, coverage=100.0% |
| Phase 5 | Live HTML Report & Read-Only Auditor CSV | **PASS** | `242.96 ms` | /report HTTP=200, manual_csv=True |
| Phase 6 | Unified Dashboard Container /health (Port 8080) | **PASS** | `25.50 ms` | status=ready, es=True, kibana=True |
| Phase 6 | Unified /api/snapshot Multi-Phase Data | **PASS** | `67.03 ms` | mode=docker, telemetry=654819 |
| Phase 6 | Dashboard UI & PDF/HTML/MD/PNG Routes | **PASS** | — | routes={'/': 200, '/report/pdf': 200, '/report/html': 200, '/report/md': 200, '/report/chart.png': 200} |
| Phase 6 | Kibana Unified Executive Dashboard | **PASS** | `2,532.07 ms` | id=sentinel-ai-unified-executive-v1, panels=6 |
| Phase 6 | Live Local CNI Host Connected (DESKTOP-839O98J) | **PASS** | `66.71 ms` | winlogbeat_events=476443, channels=['Security', 'System', 'Windows PowerShell', 'Application'], ueba_live_sessions=39 |

### Live Indexed Telemetry Counts (Phase 1 Elasticsearch, run `2026-12-19T16:57:27Z`)
- `sentinel-auth-*`: **`26`**
- `sentinel-windows-*`: **`650,286`**
- `sentinel-ml-alerts`: **`4,757`**
- `sentinel-insider-alerts`: **`70`**
- `sentinel-compliance-controls`: **`390`**
- `sentinel-compliance-summary`: **`13`**
- `sentinel-executive-reports`: **`3`**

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
- **Overall (`29` applicable, `29` assessed):** **Assessed Compliance `86.8%`**, **Conservative Readiness `86.8%`**, **Evidence Coverage `100.0%`** *(NIST CSF 2.0 `86.2%`, ISO/IEC 27001:2022 `88.2%`)*; band `STRONG POSTURE (Prototype Assessment)`. *Update 2026-12-19:* daily Elasticsearch backup with a SHA-256 verified OneDrive copy, a pre-restore integrity check, a weekly restore drill and an asset register moved `ID.AM-01`, `PR.DS-11`, `RC.RP-03`, `RC.RP-05` and `A.8.13` to `Compliant` (readiness `79.8%` to `86.8%`). The scoring formula and weights did not change. These five are now read by automated probes from evidence files and drop back to `Partially compliant` when that evidence gets old or a job fails. *Update 2026-12-14:* eight NIST rows were aligned with the official CSF 2.0 Subcategory text (`phase-5\docs\standards\README.md`); RS.CO-02 (stakeholder notification) and RC.RP-03 (backup integrity before restore) are now `Partially compliant`, so readiness fell from `81.6%` to `79.8%`.
- **Status counts:** `20 Compliant`, `9 Partially compliant`, `0 Non-compliant`, `1 Not applicable`, `0 Insufficient evidence`.
- **`PR.AA-03` (MFA) is `Partially compliant`, not `Compliant`:** password + TOTP now guards web access to the dashboard and Kibana (L5; automated test `14/14` PASS, evidence `phase-5\docs\evidence\PR.AA-03_mfa_web_access_test.json`). The ES API `9200`, Windows logon, the Phase 5 API `8002` and local loopback access are not covered. *History:* before L5 it was `Non-compliant` (overall `78.9%`, NIST `77.5%`, `17/11/1/0/1`). Sources: `8` automated-live, `2` automated-config, `20` manual-auditor.
- **`A.8.20` history (kept honest):** earlier on 2026-12-06 the new per-hop probe marked `A.8.20` `Partially compliant` (overall `76.3%`, ISO `73.5%`) because Winlogbeat → Logstash Beats (`5044`) and Kibana (`5601`) were plaintext. After TLS was enabled on both hops, `A.8.20` is **`Compliant`**: all 4 hops are encrypted, and the Beats and Kibana hops count only when a live CA-verified TLS connection succeeds (not a config string match).
- **Evidence integrity:** `20/20` manual rows have a verified evidence file (SHA-256 recorded), `0` capped by an automated probe. Manual rows are self-attested by the FYP team, not a third-party audit.
- **Disclaimer:** Academic assessment prototype — not an official NIST CSF 2.0 or ISO/IEC 27001:2022 certification.

### Phase 6 — Dual SOC Scoring (Security Posture vs Operational Health)
- **Update 2026-12-19:** posture now counts live data only (replayed flows and synthetic `EMP_` sessions are shown but not scored; a live capture older than 7 days costs 15 points). On the same data: `81.8/100`, Grade `B`, risk `MODERATE`; Network `85.0`, Insider `66.5`, sensitivity `80.4`–`83.2`. This corrects the scoring, it does not make the detectors better. The values below are from before the correction.
- **Security Posture:** **`71.5/100`, Grade `C`**, risk `HIGH` (raw weighted `71.5`, no penalties: `0` Non-compliant controls). **Operational Health:** **`100.0/100`**.
- **Risk label is borderline:** `HIGH` applies when open high-severity insider alerts exist and the score is `< 72`; at `72.0` the label was `MODERATE`; after the NIST alignment (2026-12-14) the score is `71.5`, so it is `HIGH` again. No rule or constant was changed. *History:* `66.2`, Grade `C`, risk `HIGH` (raw `71.2` − `5.0` MFA penalty) before L5.
- **Pillars:** Platform & Live CNI Telemetry `100.0`, Network AI Defense `73.1`, Insider Threat UEBA `37.0`, Compliance & Governance `79.8`.
- **Sensitivity (±20% on each constant):** `69.3`–`74.8`; the grade stays `C` across that range, but the risk label can be either `HIGH` or `MODERATE`. Most influential: `ins_high_cap`, `w_insider`. *(Before L5: `63.4`–`68.9`, grade `C`/`D`.)*
- **Triage integrity:** every triage write needs a per-analyst token (`X-Sentinel-Token`). Only a salted PBKDF2-SHA256 hash is stored, the token is compared in constant time, and the analyst name comes from the token rather than free text. A closure also needs a justification of at least `10` characters (`HTTP 400` otherwise). Every attempt (`200`/`400`/`401`/`503`) is appended to `alert_triage_audit.jsonl` with analyst, client IP and result. With no analysts configured, triage writes are refused (fail-closed). Unjustified closures do not reduce the score.
- **Unknown pillars:** if Elasticsearch is unreachable, unknown pillars are excluded rather than scored as zero, and `score_completeness_pct` is shown.
- **MITRE ATT&CK:** analyst-defined mapping (`sentinel-attack-map-1.0`), not vendor-validated. `130` network alert documents + `21/21` insider alerts tagged, `14` techniques across `10` tactics — network `T1499.002`, `T1498`, `T1110.001`, `T1190`, `T1046` (direct), `T1071.001`, `T1204.002` (approximate); insider `T1078` (approximate), `T1213`, `T1005`, `T1048`, `T1021`, `T1110`, `T1059.001`. Shown in the new **MITRE ATT&CK** dashboard tab.

### Platform Hardening & Engineering Evidence (2026-12-06)
- **Least-privilege service accounts:** each component uses its own Elasticsearch account (`sentinel_logstash_writer`, `sentinel_ml_writer`, `sentinel_ueba_writer`, `sentinel_compliance`, `sentinel_dashboard_reader`, `sentinel_report_writer`); `elastic` is kept for admin scripts (Kibana provisioning, the Phase 7 harness, snapshots). `scripts\test_least_privilege.py` → **PASS** for all 6 accounts (none superuser; must-have / must-not-have privileges confirmed with `_has_privileges`), and the read-only dashboard account's write attempt returns **HTTP 403**. Verify after the switch: **`18 PASS / 2 WARN / 0 FAIL`**, dry run `30/14` (`phase7_e2e_20261206T152002Z_VERIFIED.json`). `PR.AA-05` / `A.8.5` evidence now names the audit identity (`sentinel_compliance`, not superuser); their status was already `Compliant` and did not change.
- **Measured latency** (`phase-7\src\measure_latency.py`, single Windows host, `latency_20261206T155029Z.json`, after L2):
  - Phase 3 API inference: median `433.8 ms` / p95 `757.6 ms` (n=20).
  - Flow → ES indexed: median `502.4 ms` / p95 `835.1 ms` (n=20); ES indexing overhead median `60.6 ms`.
  - Phase 4 30-session dry run: median `7,344 ms` incl. Python start-up (n=5, all `30/14`).
  - Dashboard live-refresh snapshot: median `5,890 ms` / p95 `7,814 ms`; cached `25.6 ms` (n=20).
  - `/health` **during** the 20 back-to-back refreshes: `217/217` returned `200`, median `19.2 ms`, p95 `60.5 ms`.
  - Earlier baseline before L2 (`latency_20261206T144504Z.json`): inference `510.9 ms`, flow → ES `586.3 ms`, refresh `7,008` / `13,086 ms`.
- **L1 – Per-analyst triage tokens:** `phase-6\src\analyst_auth.py` and `scripts\create_analyst_token.py`. Live check with a throwaway test analyst, revoked afterwards: no analysts `503`, no token `401`, wrong token `401`, valid token + short note `400`, valid token on a test-only alert id `200` (analyst taken from the token). Posture `66.2` before and after (pre-L5).
- **L2 – Non-blocking dashboard refresh:** a single-flight background refresher (`phase-6\src\snapshot_refresher.py`) with merged follow-up requests. `/health` never waits for a refresh. The Docker healthcheck is now timeout 10 s / retries 5. Verify straight after 20 refreshes: `18/2/0`.
- **L3 – Per-service env files:** `scripts\make_service_env.py` writes `phase-6\.env.dashboard` and `phase-5\.env.compliance` (own service account only; git-ignored; values never printed). The phase-1 folder is no longer mounted whole. A presence-only check in both containers found `ELASTIC_PASSWORD`, `KIBANA_*` and the other services' passwords absent, and no `.env`, `*.key` or `ca.p12` files. Compliance results were unchanged (`78.9%`, `17/11/1/0/1`, pre-L5). Remaining caveat: `http.p12` is still mounted read-only into `sentinel-compliance` for the `A.8.24` existence check.
- **L4 – Off-host snapshot copy:** `scripts\es_snapshot_offhost.ps1` makes an additive robocopy (no deletes at the destination) and then checks the SHA-256 of every file. `C:` and `D:` are partitions of the same NVMe disk, so the copy goes to OneDrive, which syncs off the machine. Result: `3117/3117` files, `328,926,725` bytes, `0` mismatches (`phase-7\reports\offhost_backup_20261206T161517Z.json`). The daily schedule is documented, but no scheduled task was created.
- **L5 – Web MFA (Authelia TOTP + Caddy, `mfa\`):** Caddy on `443` asks Authelia about every request (`forward_auth`); deny-by-default, `two_factor` for `soc.sentinel.lab` and `kibana.sentinel.lab`; proxy certificate from the project CA; Kibana `5601` and the dashboard `8080` now published on `127.0.0.1` only. Automated test `mfa\test_mfa.py` (throwaway user, deleted afterwards): `14/14` PASS — no session → login portal, wrong password `401`, password only → still denied, wrong TOTP `403`, password + TOTP → dashboard and Kibana served, loopback-only bindings confirmed (`reports\mfa_web_access_test_20261206T171213Z.json`). *Caveat:* local software on this PC can still use the loopback ports (break-glass path, also used by `verify_all_phases.ps1`).
- **L6a – Exporter parity study:** `phase-3\sentinel-ai-inference\parity\REPORT.md`. No live pcaps exist, so the original vs corrected CICIDS2017 CICFlowMeter extractions were compared on the same flows (`99,844` pairs; `32,438` with identical packet counts). After a fitted per-feature scale/unit adapter, `62/79` features still differ on the strict pairs (`69/79` overall), so the differences are algorithmic. `live_unit_adapter.py` stays off by default.
- **L6b – v5 leave-one-day-out candidate (research only, not deployed):** `phase-2\sentinel-ai-ml\runs\cicids_lodo_v5_candidate\REPORT.md`. 72 features (7 capture-specific ones dropped), per-day normalisation, threshold chosen on training days only. Held-out recall / FPR: Tuesday `0.07%` / `0.60%`, Wednesday `49.9%` / `1.91%`, Thursday `51.7%` / `13.1%`, Friday `29.6%` / `16.9%`, CICDDoS2019 Portmap `15.6%` / `34.5%`. On its own training-day validation split it reaches `99.98%` recall at `1%` FPR. **v5 is not better than v4**, which stays frozen; v4's documented figures are unchanged.
- **Unit tests & CI:** `70` offline unit tests in `tests\` on 2026-12-06 (MITRE mapping copies identical + key mappings, compliance evidence verification & precedence/capping, posture formula incl. unknown-pillar renormalisation, sensitivity, triage justification & audit log, analyst tokens incl. an HTTP test of the triage endpoint, single-flight refresh / `/health` during a slow refresh, per-service env generator, exporter-parity harness, MFA helpers incl. RFC 6238 TOTP vectors) — `Ran 70 tests … OK` locally; latest run (2026-12-19): `Ran 236 tests … OK (skipped=6)` (the 6 skipped are `tests\test_backup_evidence.py`, because PyYAML is not installed in `phase-6\.venv-phase6`); `.github\workflows\ci.yml` runs them on push / pull request (Python 3.11).
- **Elasticsearch snapshots:** filesystem repository `sentinel_fs` (`path.repo`, bind-mounted `es-snapshots\`); snapshot `sentinel-20261206t150531z` = `SUCCESS`, `147` indices, `147/147` shards, `0` failures, `328.5 MB`; renamed-index restore test matched (`6 = 6` docs) and only the renamed copy was deleted. Repeat with `scripts\es_snapshot.ps1`.
- **Index health:** `147/147` `sentinel-*` indices green (live `_cat/indices`, 2026-12-06).

### Additions 2026-12-11 to 2026-12-13 (frozen models unchanged; numbers copied from the named files)
- **Explainability (SHAP).** Source: `phase-3\sentinel-ai-inference\reports\explanation_evaluation.json`.
  - `332` alerts explained (KernelSHAP), additivity error ≤ `5.6e-16`. Explain time: median `816.7 ms`, p95 `1,581 ms`.
  - Deletion test: removing the top-5 features drops the score by `0.898`, versus `0.188` for random-5; top-5 beats random in `99.7%` of alerts. Mean seed-stability Jaccard is `0.771`.
  - The reference is a protocol-matched benign median.
  - **Port-shortcut finding:** a port feature is top-1 in `62.7%` of listed top-1 entries (`205/327`). The model leans on port numbers, which is a validity limitation for unseen networks.
  - Live explanations are asynchronous (`70/70` done, `0` failed, `phase3_live_e2e_report.json`).
- **Real-time SOC alerting.** SSE stream plus a receiver push (`70` sent / `0` failed). The Phase 7 run shows `120` events sent and `0` dropped.
  - The email notifier is in dry-run (outbox + audit log), with a `300 s` heartbeat; healthchecks.io is not configured.
  - Measured delivery latency (`reports\sse_latency_20261213T145654Z.json`): `n=10` alerts, all by push; alert `@timestamp` → SSE client median `113 ms` (p95 `163 ms`); dashboard detection median `79 ms`. Single host.
- **Policy Compliance module.** This is separate from Phase 5. The sample policy has `18` rules: Pass `8` / Fail `6` / Manual `4` / Not evidenced `0`. Coverage is `77.8%` (12 Dec demo run of the fictional sample policy; archived 2026-12-16, see the 2026-12-16 additions).
  - The log-retention rule reads the live ILM policy.
  - A daily scheduled evidence task runs at 07:30.
- **Elasticsearch.** The cluster is green `233/233` after `auto_expand_replicas 0-1` on `5` Kibana system indices. ILM `sentinel-retention` (hot only, no delete) applies to new `sentinel-*` indices. The dashboard role gained `read_ilm`. Least-privilege test: `7/7` PASS (`phase-7\reports\es_green_20261212.json`).
- **SOAR-lite (dry-run only).** `6` playbooks; the demo produced `10` cases from `20` alerts. The workflow uses token-gated, audited transitions (`401`/`401`/`400` checks). No execution path exists: an AST test enforces this, and `0` firewall rules were created. Full suite: `137` tests OK.
- **Phase 2 v11 multi-split (research).**
  - Over 5 splits: `98.4 ± 0.4%` unseen-family detection at `0.99%` FPR.
  - Patator `88.9 ± 9.1%` (range `79.3–98.5%`); Botnet `87.2 ± 12.7%` (range `72.3–96.9%`).
  - Same-capture scope only; the cross-day and cross-dataset limits are unchanged.
- **Phase 4 external tests (research, dry-run).**
  - OTRF replay: `3/9` attack datasets detected; `20` alerts across `40` sessions, mostly unknown-user/login-hour false positives. There are no rules for LSASS access, 4698, 7045 or 4720.
  - CERT r4.2 test ROC AUC: frozen V3 transfer `0.400` [0.315, 0.503]; research day-level model `0.819` [0.794, 0.844]; week-level v2 `0.764` [0.736, 0.803], not better. Scenario 2 is `0/10` for these three.
  - CERT r4.2 v4 (2026-12-19, `phase-4/research/cert_r42_v4/REPORT.md`): after removing the generator artefact behind v3's `1.000`, a supervised model tested on held-out users and later months reaches ROC AUC `0.994` [0.987, 0.999], PR AUC `0.670` [0.460, 0.839], recall `82.1%` at `0.58%` FPR. It only finds scenarios it was trained on (scenario 2 left out of training: `0/10`). Like-for-like IsolationForest: `0.852`. Fourth look at the same test period, synthetic data, not deployed.
- **Java CICFlowMeter (official, Docker, offline).**
  - Units and names are fixed (`79/79`, microseconds).
  - Version-gap features are visible: Bwd bulk ×3, URG, Active times.
  - Same-flow parity with the CICIDS2017 training rows (v4, 2026-12-16; full Friday pcap from a public mirror, MD5 = CIC's official):
    - `41,224/41,956` training rows matched (`98.26%`); frozen v4 verdict agreement `100%`, recall `100%` vs `100%`.
    - Only `24/79` features match and the median score difference is `0.82`, so verdict agreement comes from the low threshold, not feature equality.
    - Full-day benign FPR `31.7%` (Java) vs `28.3%` (corrected CSV).
  - Same-packet parity with CIC's official CSV was measured on CSE-CIC-IDS2018 instead (v3, 2026-12-14; public bucket, CRC-32 verified).
    - `2,537` flows matched, `1,954` of them DoS.
    - Frozen v4 verdict agreement is `99.29%`; DoS recall is `100%` on both sides.
    - `57/78` features match on equal-packet pairs.
    - The gap is the TCP flag-count rule (0/1 in the official CSVs, counts in today's source) and subflow/active-idle logic, so live use needs a pinned older CIC release or a validated adapter.
  - Benign FPR in the first 22 min of Friday: `24.5%` (Java) vs `28.0%` (corrected CSV), a model limitation.
  - Not wired live (`phase-3\sentinel-ai-inference\parity\JAVA_CICFLOWMETER_REPORT.md`).

### Additions 2026-12-14 to 2026-12-16 (frozen models unchanged; batch dry-run still 30/14)
- **Insider UEBA on process command lines (Event 4688).** Source: `phase-4\research\live_session_20261216\REPORT.md`.
  - Signals: decoded malicious PowerShell, recon burst (≥ 3 kinds, T1033/T1082), UAC elevation of a shell (T1548.002); acting-account attribution.
  - 3-day false-positive check (`71,513` real 4688 events): PowerShell and recon rules fire only on the live test.
  - Live operator test: first session `1/4` behaviours caught; fresh re-test after the fix **`4/4`** (failed logons T1110, encoded PowerShell T1059.001, recon T1033, elevation T1548.002), both accounts HIGH.
  - Caveat: the operator account also carries older signals (IF anomaly, 4672 volume), and the recon threshold was met with no margin (3 kinds).
  - Automatic 10-minute scoring (`phase-4\src\live_insider_job.py`) with aligned hourly windows (idempotent document ids); late-indexed insider alerts now reach the live dashboard feed via `event.ingested`.
- **Lab test tooling (Phase 3).** pcap → official Java CICFlowMeter → adapter → frozen v4 scorer, per-attack results script, and a pktmon Wi-Fi → Ethernet converter (`41,431` packets: `4` junk flows before, `457` correct flows after). A 1-minute benign Wi-Fi capture alerted on `216/457` flows (known benign-FPR limit).
- **Exporter adapter v1:** the `subflow` rule lowers held-out benign FPR `30.3%` → `21.4%` at `100%` recall (`cicflowmeter_adapter_eval_friday.json`); opt-in, default off.
- **Policy tab:** demo evaluation archived; empty state until a real upload; demo policy only via a labelled "Load SAMPLE policy (demo)" button with SAMPLE / DEMO badges.
- **Scheduled next week:** lab attack test with a second device (`docs\LAB_ATTACK_TEST_RUNBOOK.md`) and email/heartbeat alert delivery.

---

## 4. Honest Limitations & Future Work

1. **Network Feature Contract Gap:** Python `cicflowmeter` live capture exports duration in seconds instead of CICIDS2017's microseconds (`35/79` numerical fields differ). The L6a parity study shows that even two CICFlowMeter versions differ algorithmically (`62/79` features after a scale/unit adapter), so a unit fix alone is not enough. Future deployment should align on one audited C++/Rust/NFStream flow exporter trained end-to-end on real labeled enterprise captures.
2. **Domain Transfer Limits:** Models trained on synthetic/lab CICIDS flows do not automatically generalize to unseen zero-day families or external datasets without periodic campaign-independent retraining and probability calibration.
3. **Insider Auth-Only Fallback:** When running `--mode live-auth` with authentication logs only, missing database query and file download counts are imputed to normal means; connecting real database audit logs and EDR/DLP file telemetry will unlock full multi-signal UEBA.
4. **Private CA, server-side TLS only:** all four ELK hops now use TLS from one project CA (`elasticsearch-ca.pem`, no CRL). Beats uses server authentication only (no client certificates / mTLS), browsers warn until the CA is imported into Windows trusted roots, and Windows `curl.exe` needs `--ssl-revoke-best-effort --cacert`.
5. **Posture Constant Sensitivity:** *Current (2026-12-19):* a ±20% change in every posture constant moves the score within `88.7`–`90.2`, grade `A` throughout; the most influential constant is the `15`-point stale-live-capture deduction. *Earlier (before the live-data scoring correction):* a ±20% change in posture constants moved the score within `69.3`–`74.8`. The grade stays `C`, but the risk label can flip between `HIGH` and `MODERATE` because the current `72.0` sits exactly on the boundary. *(Before L5: `63.4`–`68.9`, grade `C`/`D`.)*
6. **Hardening gaps closed on 2026-12-06 (with evidence):**
   - ~~Triage API not authenticated~~ → **CLOSED (L1):** per-analyst hashed tokens, fail-closed, every attempt audited (`tests\test_analyst_auth.py`; live `503/401/401/400/200` check recorded in `phase-6\reports\alert_triage_audit.jsonl`; verify after L1: `reports\history\phase7_e2e_20261206T154450Z_VERIFIED.json`).
   - ~~Dashboard misses its healthcheck during back-to-back refreshes~~ → **CLOSED (L2):** `217/217` `/health` = `200` during 20 refreshes (`reports\latency_20261206T155029Z.json`).
   - ~~Phase 5/6 containers mount the whole `phase-1` folder incl. `.env`~~ → **CLOSED (L3):** per-service env files; `ELASTIC_PASSWORD` absent in both containers (`reports\history\phase7_e2e_20261206T155801Z_VERIFIED.json`). *Residual:* `http.p12` is still mounted read-only into `sentinel-compliance`.
   - ~~No MFA (`PR.AA-03` `Non-compliant`, `-5.0` posture penalty)~~ → **PARTLY CLOSED (L5):** password + TOTP on web access to the dashboard and Kibana (`14/14` automated test). `PR.AA-03` is now `Partially compliant`; the remaining scope is listed under 8.
   - ~~Snapshots only on the same disk~~ → **CLOSED (L4):** SHA-256-verified copy in OneDrive (`reports\offhost_backup_20261206T161517Z.json`). *Residual:* it runs manually until the owner approves a scheduled task; the free OneDrive tier is 5 GB.
7. **Single-Node Elasticsearch Shards (CLOSED 2026-12-12, cluster green; backup scheduled 2026-12-19):** Historical multi-shard indices default to `number_of_replicas: 1` on a 1-node cluster (`yellow`/`red` status on legacy shards); adding a `replicas: 0` index template (and scheduling the now-scripted off-host snapshot copy) resolves `A.8.13` and cluster green state.
8. **Still open (honest):**
   - **MFA scope:** the ES API `9200`, Windows logon, the Phase 5 API `8002` and local loopback access to `5601` / `8080` are not behind MFA (why `PR.AA-03` is only `Partially compliant`).
   - **Phase 2 unseen-day generalisation** (Friday `0%` / `2.14%`, Portmap `0.0113%`) is unchanged. The separately trained v5 leave-one-day-out candidate (L6b) lowers FPR but does not recover recall on unseen attack families (Tuesday `0.07%`, Friday `29.6%`), so it is not deployed.
   - **Live CICFlowMeter feature contract** (`35/79` fields differ) is unchanged; the live exporter was not re-measured (no captures available). *Update 2026-12-13:* the official Java CICFlowMeter now runs offline in Docker and removes the unit/naming issue. *Update 2026-12-16:* its same-flow parity with the 2017 training CSV was measured on the full Friday pcap: `98.26%` of training rows matched, verdicts agree `100%`, but only `24/79` features match. On CSE-CIC-IDS2018 packets it gives the same frozen v4 verdict as CIC's official CSV on `99.29%` of `2,537` flows, but the flag-count rule differs, so it is not wired live (see §3 additions).
   - **Port-number shortcut (2026-12-11 SHAP finding):** the frozen v4 model often uses Destination/Source Port as its top reason, which may not transfer to other networks.
   - **Insider detection on external data (2026-12-12):** only `3/9` OTRF attack datasets were detected, and frozen V3 transfer to CERT r4.2 is no better than chance (AUC `0.400`, 95% CI `0.315–0.503`). Slow exfiltration (CERT scenario 2) was not detected by any model.
   - **SOAR-lite is recommendation-only:** containment actions are never executed.
   - **Update to item 7 (2026-12-12):** the cluster is now green `233/233` (`es_green_20261212.json`). ILM retention has no delete phase, so data grows without limit until a delete phase is approved.
   - **Audit client IP:** inside Docker the triage audit log records the Docker gateway address, not the analyst's browser IP.
9. **Added 2026-12-19 (honest):**
   - **Posture jump `71.5` → `89.4` is partly a scoring correction:** replayed and synthetic data are no longer scored (`71.5` → `81.8` on the same data). The rest comes from live insider rules v2, justified closure of the test alerts and new backup/restore controls. Network is `85.0` because the last live capture is older than 7 days.
   - **Insider rules v2** were designed and tested on one PC (`83/163` → `1/148` false-alert user-hours); they need testing on more hosts.
   - **Per-user block bootstrap** widens the SPEDIA F1 interval to `0.541`–`0.913` (only `11` users, `6` with malicious rows). The row-level interval `0.676`–`0.833` assumes independent rows and is too narrow.
   - **Gemini (Ask Sentinel / Investigate):** only a `12`-question smoke check, no accuracy score yet. On the free tier Google may use submitted prompts; names and IPs are masked, but event text leaves the PC. `SENTINEL_CHAT_PROVIDER=local` keeps everything on the PC.
   - **Local LLM (`qwen2.5:1.5b`, CPU):** `0%` unsupported IPs, IDs or numbers on `50` alerts, but a median of `31.7 s` per explanation.
   - **ICS/OT:** the frozen network model is not usable on Modbus/TCP traffic (`99.0%` false alerts at the deployed threshold), so industrial protocols are out of scope (`docs\CNI_ICS_SCOPE.md`).
   - **Vulnerability scan:** `24` critical findings remain in third-party images (`0` in project-built images); high findings and Windows are not covered.
10. **Scheduled and future work:**
   - **Scheduled next week:** lab live attack test with group members from a second device (`docs\LAB_ATTACK_TEST_RUNBOOK.md`). It also gives the fresh live capture the Network pillar needs.
   - **Future work (needs the owner's own action):** BitLocker on the host, a Windows minimum password length policy, and email alerts plus a heartbeat (Gmail App Password and a healthchecks.io URL; the notifier and heartbeat already run in dry-run).

---

## 5. Self-Check & 5-Minute Viva Demo Walkthrough (How to Verify Yourself)

1. **One-Command Automated Check (Run anytime in PowerShell):**
   ```powershell
   powershell -ExecutionPolicy Bypass -File "D:\Sentinel_AI_Project\verify_all_phases.ps1"
   ```
   Wait ~1–4 minutes — it verifies all 5 Docker containers, TLS/auth, model hashes, live Phase 3 inference replay, Phase 4 UEBA, Phase 5 compliance, and Phase 6 dashboards, and opens/updates `phase-7\reports\phase7_evaluation_report.html`.
2. **Open the 4 Key Visual Pages in Chrome/Edge:**
   - **Unified SOC Dashboard (Phase 6):** `http://127.0.0.1:8080` *(click through all 7 tabs, including **MITRE ATT&CK**, + **Download Executive PDF**; triage buttons ask for your analyst token from `scripts\create_analyst_token.py`)*
   - **Phase 5 Compliance Report:** `http://127.0.0.1:8002/report`
   - **Kibana Unified Executive Dashboard:** `https://localhost:5601/app/dashboards#/view/sentinel-ai-unified-executive-v1` *(login `elastic` + `.env` password; import `elasticsearch-ca.pem` into Windows trusted roots to avoid the browser warning)*
   - **MFA demo:** open `https://soc.sentinel.lab` → redirected to Authelia → password → 6-digit code → dashboard. Re-run the evidence with `phase-2\sentinel-ai-ml\.venv-team\Scripts\python.exe mfa\test_mfa.py`.
   - **Phase 7 Verification Scorecard:** open `D:\Sentinel_AI_Project\phase-7\reports\phase7_evaluation_report.html`

---

## 6. Viva Defense Q&A Guide (Top 21 Questions)

1. **Why use a weighted hybrid (`RF 0.1 + XGB 0.1 + DNN 0.8`) instead of one model?**  
   Tree ensembles capture sharp feature thresholds while the scaled DNN learns smooth multi-feature correlations; validation-only soft-voting achieved `100%` dev attack recall within the `<= 5%` FPR cap (`4.40%`).
2. **Why does Phase 3 use CICIDS-contract replay instead of claiming live Wi-Fi detection is production-ready?**  
   Our live measurement audit proved a seconds-vs-microseconds mismatch (`35/79` fields) in `cicflowmeter`. Honest engineering documents that boundary rather than hiding miscalibrated live predictions.
3. **How do you prevent false alarms for high-activity roles like `db_admin` in Phase 4?**  
   `DualBaselineTransformer` scores each session against **both** the employee's own historical baseline (`z_user`) and their peer role baseline (`z_role`), so `95` DB queries is `none` for a `db_admin` yet triggers `high` for an `intern`.
4. **Why report Track A (`SPEDIA 2025`, F1 `0.7606`) separately from Track B (`Sentinel-AI V3`, F1 `0.9242`)?**  
   SPEDIA provides external validity on real noisy SIEM/auditd exercise logs (`2.92%` FPR vs `17.77%` rules-only), while V3 validates all 10 roadmap features end-to-end with `0%` train-test leakage.
5. **Why does Phase 5 report BOTH Assessed Compliance and Conservative Readiness, and why did the score dip to `76.3%` and come back to `78.9%` (now `81.6%`)?**  
   Conservative Readiness counts any control without evidence as `0`, so it exposes missing auditor evidence. Now all `20` manual rows link to a SHA-256-verified evidence file (`100%` coverage), so both scores are equal (`81.6%` after L5 moved `PR.AA-03` to `Partially compliant` on automated test evidence). The per-hop `A.8.20` check first exposed plaintext Beats `5044` and Kibana `5601` (dip to `76.3%`); we then enabled CA-verified TLS on both hops, and the probe now confirms them with live TLS connections, so `A.8.20` is `Compliant` again on real evidence. Manual rows are self-attested by the team, and this is not an official certification.
6. **How is the ELK stack secured against unauthenticated access or snooping?**  
   Elasticsearch enforces HTTPS via `http.p12` + CA verification (`elasticsearch-ca.pem`, `verify=False` never used) and rejects unauthenticated requests (`HTTP 401`); Logstash → ES, Winlogbeat → Logstash (`5044`, `verification_mode: full`) and Kibana (`5601`, HTTPS only) are also TLS-encrypted with the same CA, while secrets stay inside `.env` (`.gitignore` protected).
7. **Why did `phase-2` use Python `3.9.13` everywhere?**  
   Preserves binary/pickle compatibility for `numpy==1.23.5`, `scikit-learn==1.6.1`, `tensorflow==2.10.1`, and `joblib==1.5.3` across Phases 2–7 without `numpy._core` serialization errors.
8. **How do Phases 1–7 fit into a real SOC workflow?**  
   Phase 1 ingests & stores telemetry → Phases 2/3 score network flows → Phase 4 detects behavioral insider risks → Phase 5 continuously verifies technical controls → Phase 6 presents executive posture + PDF/Kibana views → Phase 7 automates end-to-end health & integrity regression checks.
9. **Why not use the `elastic` superuser everywhere?**  
   Least privilege limits the damage if one component or its credential is compromised. Each service account has only the index privileges its code needs; we test this with `_has_privileges` and a real write attempt by the read-only dashboard account, which Elasticsearch rejects with `HTTP 403`.
10. **How fast is detection end to end?**  
   On our single workstation, a flow goes from the receiver through the API to an acknowledged Elasticsearch document in a median `502.4 ms` (p95 `835.1 ms`, n=20); model inference is `433.8 ms` of that (`latency_20261206T155029Z.json`). After batch scoring was added on 2026-12-19 (frozen models unchanged, same decisions on `60` test flows), the flow → ES median was `140`–`299 ms` in 11 verify runs and `477 ms` in the latest, slower run, and one API client went from `1.5` to `12.5` flows/s (`throughput_20261219T054150Z_before.json` / `…055003Z_after.json`). These are lab numbers for one laptop.
11. **How do you know the scoring logic is correct and stays correct?**  
   The offline unit tests in `tests\` (`70` on 2026-12-06, many more since) pin the compliance precedence rules, posture formula, sensitivity analysis, triage rules and MITRE mapping, and GitHub Actions runs them on every push; the live stack is checked separately by `verify_all_phases.ps1`.
12. **How would you recover from data loss?**  
   Elasticsearch snapshots of all `sentinel-*` indices go to a registered filesystem repository; the first snapshot succeeded for `147/147` shards and a restore to a renamed index reproduced the same document count. `scripts\es_snapshot_offhost.ps1` then copies the repository to OneDrive (our `C:` and `D:` are one physical disk) and checks every file by SHA-256: `3117/3117` matched. Since 2026-12-19 a daily scheduled job does the snapshot and the verified OneDrive copy (`159/159` shards, `3976/3976` files), and a weekly drill restores everything after an integrity check (`159/159` indices, `654,789` documents).
13. **Who can change an alert's triage status, and can someone fake a closure?**  
   Only a holder of a personal analyst token. The server stores just a salted PBKDF2 hash, compares tokens in constant time, and takes the analyst's name from the token, not from the request. A closure still needs a written justification of at least 10 characters, and every attempt, including rejected ones, is appended to the audit log. With no analysts configured, triage writes are refused.
14. **Do the dashboard containers hold the admin password?**  
   No. Each container gets only its own least-privilege account from a generated per-service env file. We checked inside both containers that `ELASTIC_PASSWORD` is absent and that no `.env` or private-key files are present, without printing any values. One residual remains: the ES HTTP keystore `http.p12` is mounted read-only into the compliance container for an evidence check.
15. **Is MFA in place?**  
   For web access, yes. Caddy on port `443` asks Authelia about every request to the dashboard and Kibana. The policy is deny-by-default and needs a password plus a TOTP code. Kibana and the dashboard now listen on `127.0.0.1` only. An automated test with a throwaway user passed `14/14`: no session is redirected, password-only is still denied, a wrong code gets `403`, and password + code is let through. We moved `PR.AA-03` only to `Partially compliant`, because the ES API, Windows logon, the Phase 5 API and local software on the host can still bypass the proxy. The local bypass is deliberate: it is our break-glass path. The posture penalty disappeared, and the score went from `66.2` to `72.0`. The risk label changed to `MODERATE` only because `72.0` sits exactly on the rule's boundary, so we present it as borderline.
16. **Did you try to fix the Phase 2 generalisation gap?**  
   We trained a separate v5 candidate with leave-one-day-out validation. It drops 7 capture-specific features (ports, header lengths, initial window sizes), normalises per day, and picks its threshold on training days only. On held-out days its FPR is much lower, but recall on attack families it never saw stays low (Tuesday `0.07%`, Wednesday `49.9%`, Thursday `51.7%`, Friday `29.6%`), even though it reaches `99.98%` on its own training-day validation. So it is not better than v4, and we did not deploy it. That gap is the generalisation limit, now measured instead of assumed.
17. **Can you fix the live CICFlowMeter mismatch with a unit converter?**  
   Only partly. We compared two CICFlowMeter extractions of the same CICIDS2017 flows. After fitting a per-feature scale/unit adapter, `62/79` features still differed, so the differences come from how the exporter computes features, not from units. The adapter therefore stays off by default, and the real fix is retraining on one audited exporter.
18. **Why did the overall score jump from `71.5` (C) to `89.4` (A)? Did you just change the formula?**  
   Partly, and we say so. Replayed CICIDS2017 flows and synthetic demo sessions used to cost points as if they were real attacks on this network; now they are shown but not scored, and every live alert counts. That correction alone gave `81.8` on the same data. The rest is real work: live insider rules v2 cut false alerts from `83/163` to `1/148` user-hours while still catching `5/5` test attacks, and daily verified backups, a restore drill and an asset register raised compliance from `79.8%` to `86.8%`. The ±20% sensitivity range is `88.7`–`90.2`.
19. **Does Ask Sentinel send your logs to Google?**  
   Only if a Gemini key is set. The model gets fixed read-only tools, user names and IPs are masked first, and counts are worded by our code, not the model. On the free tier Google may use the prompts, so `SENTINEL_CHAT_PROVIDER=local` keeps everything on the PC with Ollama. Alert explanations and the PDF report always run locally. Gemini has only had a `12`-question smoke check, so we do not quote an accuracy for it.
20. **Your title says CNI. Does it protect industrial control systems?**  
   No. It protects the IT network and staff computers of a CNI organisation. We tested the frozen network model on public Modbus/TCP traffic: at the deployed threshold it raised false alerts on `99.0%` of normal flows, so industrial protocols need their own training data and are out of scope (`docs\CNI_ICS_SCOPE.md`).
21. **How sure are you of the insider F1 of `0.7606`?**  
   Less sure than the usual interval suggests. Rows from one user are correlated, so we also resampled whole users (block bootstrap). With only `11` users the 95% interval is `0.541`–`0.913`, wider than the row-level `0.676`–`0.833`. We report both.
