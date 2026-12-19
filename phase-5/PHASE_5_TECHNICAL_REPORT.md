# Sentinel-AI Module 5 (Phase 5) — Technical Work Summary & Upgrade Report

**Module:** Automated Compliance Auditing (`NIST CSF 2.0` & `ISO/IEC 27001:2022`)  
**Workspace Path:** `C:\Users\IT STOCK\Desktop\phase-5\`  
**Runtime:** Python `3.9.13` (`numpy 1.23.5`, `pandas 2.3.3`, `matplotlib 3.9.4`, `requests 2.32.5`, `PyYAML 6.0.2`)  
**Date:** 30 November 2026

---

## 1. Executive Summary

Phase 5 implements Sentinel-AI's compliance posture engine around **30 representative controls** spanning all **6 NIST CSF 2.0 functions** (`GOVERN`, `IDENTIFY`, `PROTECT`, `DETECT`, `RESPOND`, `RECOVER` — 19 controls) and all **4 ISO/IEC 27001:2022 Annex A categories** (`Organizational`, `People`, `Physical`, `Technological` — 11 controls).

Unlike the initial notebook prototype (which used `np.random.choice` and hardcoded `= 1` overrides), the upgraded Phase 5 module performs **real configuration and live ELK/AI telemetry probing**, preserves human auditor inputs **read-only**, enforces all **5 official compliance statuses**, reports **honest dual metrics**, pushes ECS documents to **Elasticsearch**, and runs as a **separate Dockerized HTTP microservice** on port `8002`.

---

## 2. Seven Critical Upgrades Over the Earlier Prototype (`legacy_v1_original/`)

| # | Gap in Earlier Notebook (`legacy_v1_original/`) | How Upgraded Phase 5 Resolves It |
|---|---|---|
| 1 | `np.random.choice([1,0], p=[0.7,0.3])` generated fake compliance scores and overwrote `evidence_input.csv` on every run. | Removed all random generation. `data/manual_evidence.csv` is strictly **read-only** (SHA-256 verified unchanged after runs). |
| 2 | Only 2 "auto-detected" controls (`Anomaly detection system deployed`, `Continuous monitoring active`) were hardcoded `= 1` regardless of real system state. | Built `src/evidence_collector.py` with real disk probes (`elasticsearch.yml`, `logstash.conf`, `docker-compose.yml`, `.gitignore`, TLS certs, Phase 4 `model_manifest.json`) and live TLS ELK probes (`HTTP 401` check, `/_cluster/health`, index counts, Kibana `/api/status`). |
| 3 | Only binary `1/0` existed; missing the 5 required statuses. | Full support for **`Compliant`**, **`Partially compliant`**, **`Non-compliant`**, **`Insufficient evidence`**, and **`Not applicable`**. |
| 4 | Controls lacked official framework IDs, severities, and remediation advice. | Added official NIST CSF 2.0 (`GV.PO-01`..`RC.RP-03`) & ISO 27001:2022 (`A.5.1`..`A.8.20`) IDs, weights (`1–3`), severities (`critical`/`high`/`medium`), and concrete remediation steps in `config/controls_catalog.json`. |
| 5 | Single metric (`83.3%`) hid unassessed manual controls and mixed transit TLS with encryption at rest. | Reports **Assessed Compliance %**, **Conservative Readiness %** (unassessed = `0%`), and **Evidence Coverage %** separately; `PR.DS-01` honestly reports `Partially compliant` until OS disk encryption at rest is verified. |
| 6 | No Elasticsearch output or Kibana-ready ECS schema. | `build_es_documents()` & `run_compliance_audit.py --push-es` export 31 ECS docs (`30` controls -> `sentinel-compliance-controls`, `1` summary -> `sentinel-compliance-summary`) over verified HTTPS. |
| 7 | Notebook-only; no Docker container service as required by the spec. | Added `src/app.py` (`ThreadingHTTPServer` on port `8002`: `/health`, `/audit/latest`, `POST /audit/run`, `/report`), `Dockerfile` (`python:3.9.13-slim`), and `docker-compose.yml`. |

---

## 3. Verified Execution Results (Observed Offline & API Checks)

### A. Default Honest Audit (`data/manual_evidence.csv` — Unreviewed Manual Controls)
With Phase 1 Docker stopped at test time and no manual auditor sign-offs fabricated:
- **Posture Band:** `INCOMPLETE EVIDENCE — Additional Auditor & System Verification Required`
- **Total / Applicable / Assessed Controls:** `30` / `30` / `10`
- **Evidence Coverage:** **`33.3%`** (`10/30` controls verified via real Phase 1 & Phase 4 disk/config probes)
- **Assessed Compliance Score (on the 10 probed controls):** **`50.0%`**
- **Conservative Readiness Score (unassessed treated as 0%):** **`22.4%`**
- **Status Counts:** `Partially compliant: 10` (`automated-config`), `Insufficient evidence: 20` (`unassessed`), `Compliant: 0`, `Non-compliant: 0`, `Not applicable: 0`
- **`data/manual_evidence.csv` SHA-256:** `F03C6051CB70FD35171B70F799D285CB57B42CB5B5A963975DBA45BAE900B586` (verified identical before and after execution).

### B. 5-Status Math Verification (`data/sample_auditor_filled_evidence.csv`)
Testing all 5 official statuses simultaneously:
- **Posture Band:** `WEAK — Priority Remediation Required`
- **Total / Applicable / Assessed Controls:** `30` / `27` (`3` `Not applicable` excluded) / `24`
- **Evidence Coverage:** **`88.9%`**
- **Assessed Compliance Score:** **`54.9%`** | **Conservative Readiness Score:** **`50.9%`**
- **Status Counts:** `Compliant: 7`, `Partially compliant: 14`, `Non-compliant: 3`, `Insufficient evidence: 3`, `Not applicable: 3`.

### C. Service, Notebook, and Artifacts Verification
- **HTTP Microservice (`src/app.py` on `127.0.0.1:8002`):** `GET /health` (`200`, `controls_count: 30`), `GET /audit/latest` (`200`), `GET /report` (`200`, `13,101` bytes HTML), `POST /audit/run` (`200`) all verified.
- **Notebook (`compliance_audit.ipynb`):** Executed headlessly via `nbclient` in `.venv-phase5` (`5/5` code cells with outputs, `0` errors).
- **ECS Dry-Run (`reports/sample_es_compliance_docs.jsonl`):** `31` valid ECS records (`30` controls + `1` summary).
- **Docker Compose (`docker-compose.yml`):** Validated YAML defining `sentinel-compliance` container.

### D. Current Live Verified Result (2026-12-06 — supersedes A/B as the project's reported score)
Sections A and B above are kept as development-stage tests. The live audit on `2026-12-06` (`reports/compliance_summary.json`) gives:
- **Posture Band:** `MODERATE — Remediation Needed`
- **Total / Applicable / Assessed Controls:** `30` / `29` / `29` — **Evidence Coverage `100.0%`**
- **Assessed Compliance = Conservative Readiness:** **`78.9%`** — NIST CSF 2.0 `77.5%`, ISO/IEC 27001:2022 `82.4%`
- **Status Counts:** `Compliant: 17`, `Partially compliant: 11`, `Non-compliant: 1` (`PR.AA-03` MFA), `Not applicable: 1`, `Insufficient evidence: 0`
- **`A.8.20` = `Compliant`:** all 4 hops encrypted — ES HTTPS, Logstash → ES TLS, Winlogbeat → Logstash Beats (`5044`) TLS, Kibana HTTPS (`5601`). Beats and Kibana count only when a live CA-verified TLS connection succeeds (`beats_tls_verified`, `kibana_https_verified` in `src/evidence_collector.py`), not on a config string match.
- **History (kept honest):** earlier on 2026-12-06 the per-hop probe marked `A.8.20` `Partially compliant` (`76.3%` overall, ISO `73.5%`) because Beats and Kibana were plaintext; TLS was then enabled on both hops and the score returned to `78.9%` on live evidence.
- **Evidence integrity:** `20/20` manual rows have a verified evidence file (SHA-256 recorded), `0` capped by probe. Manual rows are self-attested by the FYP team, not a third-party audit; this is not an official NIST/ISO certification.

---

## 4. Viva Defense Q&A & Honest Limitations

1. **Why is the default Readiness Score `22.4%` instead of `83.3%`?**  
   Because `83.3%` in V1 came from random `0/1` flips and hardcoded `= 1` overrides. In V2, unreviewed organizational/people/physical controls are honestly marked `Insufficient evidence` (`0%` conservative contribution) and technical controls are marked `Partially compliant` when Phase 1/4 configs exist on disk while live Docker services are stopped — demonstrating genuine scientific integrity.
2. **How does Phase 5 connect to Phase 1, Phase 3, and Phase 4?**  
   `evidence_collector.py` directly inspects Phase 1's `elasticsearch.yml`, `logstash.conf`, `docker-compose.yml`, `.gitignore`, live `HTTP 401` enforcement, and indexed log counts (`sentinel-auth-*`, `sentinel-windows-*`), plus Phase 4's `model_manifest.json` and `sentinel-insider-alerts` (and Phase 3's `app.py` / `sentinel-ml-alerts` when merged).
3. **Why is `PR.DS-01` (data at rest; TLS in transit is shown as supporting evidence) `Partially compliant` even when Phase 1 is live?**  
   Because Elasticsearch verifies TLS encryption **in transit** (`http.p12` + `elasticsearch-ca.pem`), whereas OS/volume encryption **at rest** (BitLocker/LUKS) must be confirmed by an auditor or host check.
4. **Is this an official ISO/NIST certification tool?**  
   No — it is an academic automated security-posture assessment tool covering a 30-control subset of NIST CSF 2.0 and ISO/IEC 27001:2022, explicitly separating automated technical verification from manual auditor evidence.

## Update 2026-12-14: NIST CSF 2.0 ID alignment
After the official NIST CSF 2.0 text (NIST CSWP 29) was added to the project (`docs/standards/`), eight NIST rows were checked against the official Subcategory wording. Four were re-mapped to the correct ID (ID.RA-05, ID.RA-01, DE.AE-06, PR.DS-11), two kept their ID but now use the official meaning (RS.CO-02 and RC.RP-03, both now `Partially compliant`), and two were re-titled (PR.DS-01, DE.CM-01). Readiness went from `81.6%` to `79.8%`. Full before/after table: `docs/standards/README.md`.

## Update 2026-12-19: backup, restore drill, asset register and vulnerability scan
Readiness went from `79.8%` to `86.8%` (NIST `78.8%` to `86.2%`, ISO `82.4%` to `88.2%`). `20` controls are Compliant, `9` Partially compliant, `0` Non-compliant, `1` Not applicable. The formula, weights and controls did not change.

| Control | New evidence | Status |
|---|---|---|
| `PR.DS-11`, `A.8.13` | Daily task: snapshot, SHA-256 manifest, verified OneDrive copy of the data and the 7 frozen model files | Compliant |
| `RC.RP-03` | SHA-256 manifest check and Elasticsearch `_verify_integrity` run before a restore; a failure stops it | Compliant |
| `RC.RP-05` | Weekly drill: 159 of 159 indices restored under new names, counts matched, copies deleted | Compliant |
| `ID.AM-01` | Generated register of hardware, software, containers, data and models for the lab host | Compliant |
| `ID.RA-01` | Trivy scan of 7 container images and 12 dependency files. New base images for Phase 5 and 6 cut critical findings from 69 to 24 (0 in the project-built images); draft triage of the rest done, high findings and Windows not covered | Partially compliant |

- **Change in how evidence is read:** `PR.DS-11`, `RC.RP-03` and `RC.RP-05` were self-attested rows and are now automated probes. All five Compliant controls above need fresh evidence (backup 3 days, drill 10 days, register 35 days) and registered tasks for the backup and restore controls. Otherwise they fall back to Partially compliant.
- **Limits:** the drill uses the same cluster, the OneDrive copy has no extra encryption of its own, and the register covers only the lab host.
- **Future work (owner decision):** `PR.DS-01` BitLocker, `PR.AA-01` Windows password length, `RS.CO-02` real alert e-mails. `PR.AA-03`, `A.5.19`, `A.6.3`, `A.7.2` and `A.7.13` also stay Partially compliant.
- The asset register and the CVE list stay on the lab PC because the repository is public, so a fresh clone scores `ID.AM-01` lower until `scripts/asset_register.py` is run.
- Scripts: `scripts/es_backup_job.py`, `scripts/register_backup_tasks.ps1`, `scripts/asset_register.py`, `scripts/vuln_scan.py`. Tests: `tests/test_backup_evidence.py`.
