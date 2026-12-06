# Sentinel-AI Phase 5 (Automated Compliance Auditing) — Team Handover & Setup Guide

**Module:** Phase 5 — Evidence-Driven Compliance Auditing (NIST CSF 2.0 & ISO/IEC 27001:2022)  
**Target Runtime:** Windows 11 + Python `3.9.13` (or standalone Docker container on port `8002`)  
**Audience:** Team members adding `phase-5` alongside existing `phase-1`, `phase-2`, `phase-3`, and `phase-4` folders inside `Sentinel_AI project`.

---

## 1. What Is Module 5 (Phase 5)?

While Phases 2–4 detect **network attacks** and **insider anomalies**, **Phase 5 evaluates organizational and technical security posture** against **30 official controls** across **NIST CSF 2.0** (all 6 functions: `GOVERN`, `IDENTIFY`, `PROTECT`, `DETECT`, `RESPOND`, `RECOVER`) and **ISO/IEC 27001:2022** (all 4 Annex A categories: `Organizational`, `People`, `Physical`, `Technological`).

It is an **automated security assessment prototype** (not an official certification) supporting all **5 official compliance statuses**:
- `Compliant` (`1.0`)
- `Partially compliant` (`0.5`)
- `Non-compliant` (`0.0`)
- `Insufficient evidence` *(excluded from assessed compliance %; lowers evidence coverage % and conservative readiness %)*
- `Not applicable` *(excluded from both denominators)*

---

## 2. File-by-File Map (What Each File Does)

| Path inside `phase-5\` | Purpose |
|---|---|
| `config\controls_catalog.json` | Official 30-control catalog (19 NIST CSF 2.0 + 11 ISO/IEC 27001:2022) with control IDs, severities, weights, probe keys, and remediation advice. |
| `data\manual_evidence.csv` | **Read-only template** edited manually by a human auditor for organizational/people/physical controls (never overwritten by code). |
| `data\sample_auditor_filled_evidence.csv` | Example auditor-completed CSV demonstrating all 5 compliance statuses (`Compliant`, `Partially compliant`, `Non-compliant`, `Insufficient evidence`, `Not applicable`). |
| `src\evidence_collector.py` | Automatically probes Phase 1 configs (`elasticsearch.yml`, `logstash.conf`, `docker-compose.yml`, `.gitignore`, TLS certs), Phase 3/4 artifacts, and live ELK endpoints over verified HTTPS (`elasticsearch-ca.pem`). |
| `src\compliance_engine.py` | Merges catalog + manual CSV + automated probes, computes dual metrics (**Assessed Compliance %**, **Conservative Readiness %**, **Evidence Coverage %**), generates prioritized gaps, HTML/Markdown reports, PNG charts, and ECS documents. |
| `src\run_compliance_audit.py` | CLI runner (`--dry-run`, `--push-es`, `--manual-csv`, `--phase1-dir`, `--phase4-dir`). |
| `src\app.py` | Standalone HTTP microservice on port `8002` (`/health`, `/audit/latest`, `POST /audit/run`, `/report`). |
| `Dockerfile` & `docker-compose.yml` | Runs `sentinel-compliance` as a separate Docker container on port `8002`. |
| `compliance_audit.ipynb` | Executed Jupyter notebook showing framework/function breakdowns, prioritized gaps, charts, and 5-status math demo. |
| `reports\` | Generated `compliance_summary.json`, `compliance_audit_results.csv`, `compliance_report.html`, `compliance_report.md`, `sample_es_compliance_docs.jsonl`, and 3 PNG charts. |
| `requirements.txt` & `requirements-docker.txt` | Pinned Python `3.9.13` dependencies matching Phases 2–4. |

---

## 3. How to Add `phase-5` Into Your Existing Project

Open **Windows PowerShell** and set `$Project` to your unified `Sentinel_AI_Project` root:

```powershell
$Project = "D:\Sentinel_AI_Project"
Test-Path $Project
```

Extract `phase-5-share.zip` (or copy the `phase-5` folder) directly into `$Project` so `phase-5` sits beside `phase-1`, `phase-2`, `phase-3`, and `phase-4`:

```powershell
Expand-Archive -LiteralPath (Join-Path $env:USERPROFILE "Downloads\phase-5-share.zip") -DestinationPath $Project -Force
cd (Join-Path $Project "phase-5")
Get-ChildItem -Name
```

---

## 4. Python 3.9.13 Environment Setup

### Option A: Reuse Your Existing `.venv-team` (from Phase 2)
```powershell
$Py = Join-Path $Project "phase-2\sentinel-ai-ml\.venv-team\Scripts\python.exe"
& $Py -m pip install PyYAML==6.0.2
& $Py -c "import pandas, yaml, requests, matplotlib; print('OK')"
```

### Option B: Create Dedicated `.venv-phase5`
```powershell
cd (Join-Path $Project "phase-5")
py -3.9 -m venv .venv-phase5
$Py = ".\.venv-phase5\Scripts\python.exe"
& $Py -m pip install --upgrade pip
& $Py -m pip install -r .\requirements.txt
```

---

## 5. How to Run, View Reports & Push to Live Kibana

### A. Offline Audit & Report Viewing (No Docker Needed)
```powershell
cd (Join-Path $Project "phase-5")
& $Py .\src\run_compliance_audit.py --dry-run
```
Open `reports\compliance_report.html` in any browser to view the full formatted compliance report, or view the 3 PNG charts in `reports\`.

To test how all 5 statuses affect scoring using the sample auditor CSV (without modifying `data\manual_evidence.csv`):
```powershell
& $Py .\src\run_compliance_audit.py --manual-csv .\data\sample_auditor_filled_evidence.csv --dry-run
```

### B. Live Phase 1 ELK Push & Kibana View
1. Start Phase 1 ELK (`docker compose up -d` in `phase-1\Sentinel AI`) and wait until `sentinel-elasticsearch` and `sentinel-kibana` show **`(healthy)`** in `docker compose ps`.
2. Run the audit with `--push-es` (connects to `https://127.0.0.1:9200` using `elasticsearch-ca.pem` and `.env`). It authenticates as the least-privilege `sentinel_compliance` account (`SENTINEL_COMPLIANCE_ES_USER` / `_PASSWORD` in `.env`, created by `scripts\es_least_privilege.py`; falls back to `elastic` if missing). Latest run (2026-12-06, after L5): `81.6%` overall (NIST `81.2%`, ISO `82.4%`), status counts `17/12/0/0/1`. `PR.AA-03` (MFA) is `Partially compliant`, based on the automated web-MFA test evidence `docs\evidence\PR.AA-03_mfa_web_access_test.json` (`14/14` PASS). It is not `Compliant`, because the ES API, Windows logon, the Phase 5 API `8002` and local loopback access are not behind MFA. *(Before L5: `78.9%`, NIST `77.5%`, `PR.AA-03` `Non-compliant`.)* `PR.AA-05` / `A.8.5` evidence names the audit identity (`sentinel_compliance`, not superuser).
   ```powershell
   cd (Join-Path $Project "phase-5")
   & $Py .\src\run_compliance_audit.py --push-es
   ```
   *(If your Phase 1 or Phase 4 folders are elsewhere, pass `--phase1-dir "<path>"` and `--phase4-dir "<path>"`.)*
3. In **Kibana (`https://localhost:5601`) → Analytics → Discover**, create data views for: *(HTTPS only — import `phase-1\Sentinel AI\elasticsearch\config\certs\kibana\elasticsearch-ca.pem` into Windows trusted roots to avoid the browser warning; for `curl.exe` use `--ssl-revoke-best-effort --cacert <that file>`)*
   - `sentinel-compliance-controls` (`@timestamp`)
   - `sentinel-compliance-summary` (`@timestamp`)

### C. Run as a Separate Docker Container (Port `8002`)
With **Docker Desktop** running:
```powershell
cd (Join-Path $Project "phase-5")
docker compose up -d --build
```
Test the microservice endpoints in PowerShell or your browser:
```powershell
Invoke-RestMethod http://127.0.0.1:8002/health
Invoke-RestMethod http://127.0.0.1:8002/audit/latest | Select-Object posture_band, overall
```
Open **http://127.0.0.1:8002/report** in your browser for the live HTML compliance dashboard!

*(To let the `sentinel-compliance` container probe Phase 1 containers directly over Docker's network, uncomment the `external/phase-1`, `external/phase-4` volume mounts and `sentinelai_default` network block in `docker-compose.yml` after Phase 1 is running.)*

---

## 6. How an Auditor Completes Manual Controls

Open `data\manual_evidence.csv` in Excel or VS Code and update `status` (`Compliant`, `Partially compliant`, `Non-compliant`, or `Not applicable`), `auditor_notes`, `evidence_ref`, `reviewed_by`, and `reviewed_date` for organizational, people, and physical controls — then re-run `run_compliance_audit.py`. The script **never overwrites** your edits!
