# Sentinel-AI Unified Project (`D:\Sentinel_AI_Project`)

**AI-Driven Threat Detection, Insider UEBA, Real-Time Inference & Automated Compliance Auditing Platform**  
*(Final Year Project — Phases 1 through 7 Consolidated & Live-Verified)*

---

## Latest verified results (2026-12-06)

*(Source: `phase-7\reports\history\phase7_e2e_20261206T152002Z_VERIFIED.json` — latest run, after TLS on all hops and least-privilege service accounts, `phase-5\reports\compliance_summary.json`, `phase-6\reports\executive_summary.json`)*

- **`verify_all_phases.ps1`:** `VERIFIED (FYP READY)` — **`18 PASS` | `2 WARN` | `0 FAIL`**. Frozen-model SHA-256 hashes **`7/7`** match the pinned values (`6` Phase 2 artifacts + Phase 4 `insider_model_bundle.pkl`). Phase 4 dry run unchanged: `30` scored / `14` alerts. Elasticsearch: **`147/147`** `sentinel-*` indices green (live `_cat/indices`, 2026-12-06).
- **Phase 5 Compliance (`30` controls, `29` applicable):** Overall **`78.9%`** — NIST CSF 2.0 **`77.5%`**, ISO/IEC 27001:2022 **`82.4%`**. Status counts: `Compliant 17`, `Partially compliant 11`, `Non-compliant 1` (`PR.AA-03` MFA), `Not applicable 1`, `Insufficient evidence 0`. Band: `MODERATE — Remediation Needed`.
  - **`A.8.20` is `Compliant`:** all 4 ELK hops are TLS-encrypted (see *Transport security* below). The Beats and Kibana hops count only when a live CA-verified TLS connection succeeds. *History:* earlier the same day the new per-hop probe marked `A.8.20` `Partially compliant` (overall `76.3%`, ISO `73.5%`) because Beats `5044` and Kibana `5601` were still plaintext; enabling TLS on both hops brought it back to `78.9%`.
  - **Evidence integrity:** `20/20` manual rows have a verified evidence file (SHA-256 recorded), `0` capped by an automated probe. Manual rows are self-attested by the FYP team, not a third-party audit. This is **not** an official NIST or ISO certification.
- **Phase 6 Security Posture:** **`66.2/100`, Grade `C`**, risk `HIGH` *(was `65.4` while `A.8.20` was partial)* = raw `71.2` − `5.0` MFA penalty (`PR.AA-03`). **Operational Health: `100.0/100`**. Pillars: Platform `100.0`, Network `73.1`, Insider `37.0`, Compliance `78.9`.
  - **Sensitivity (±20% on every constant):** score range `63.4`–`68.9`; the grade can move between `C` and `D` (not stable). Most influential constants: `ins_high_cap`, `w_insider`.
  - **Triage integrity:** closing an alert requires an analyst name + justification of at least `10` characters (`HTTP 400` otherwise); every change is appended to `alert_triage_audit.jsonl`; unjustified closures do not reduce the score.
  - **Unknown pillars:** if Elasticsearch is unreachable, unknown pillars are excluded (not scored as zero) and `score_completeness_pct` is shown.
- **MITRE ATT&CK tagging:** analyst-defined mapping (`sentinel-attack-map-1.0`), **not vendor-validated**. `130` network alert documents + `21/21` insider alerts tagged, `14` techniques across `10` tactics.
  - Network: `T1499.002`, `T1498`, `T1110.001`, `T1190`, `T1046` (direct); `T1071.001`, `T1204.002` (approximate).
  - Insider: `T1078` (approximate), `T1213`, `T1005`, `T1048`, `T1021`, `T1110`, `T1059.001`.
  - New dashboard tab: **MITRE ATT&CK** on `http://127.0.0.1:8080`.

### What changed
1. **Evidence-verified manual compliance** — each of the `20` manual rows now points to an evidence file whose SHA-256 is recorded and checked.
2. **Honest `A.8.20` TLS probe** — checks TLS separately for each hop (ES HTTPS, Logstash → ES, Winlogbeat → Logstash Beats `5044`, Kibana `5601`) instead of a single file-wide string match; Beats and Kibana are confirmed by live CA-verified TLS connections.
3. **Triage justification guard + audit log** — analyst name + justification required to close alerts; append-only `alert_triage_audit.jsonl`.
4. **Posture sensitivity + unknown-pillar handling** — ±20% sensitivity range reported; unavailable pillars excluded with a completeness percentage.
5. **MITRE ATT&CK tagging** — network and insider alerts tagged with technique/tactic IDs and shown in a new dashboard tab.
6. **TLS on Beats `5044` and Kibana `5601`** — the last two plaintext hops are now encrypted with the project CA (see below).

### Transport security (all 4 ELK hops)

| Hop | Encryption | How it is verified |
|---|---|---|
| Clients → Elasticsearch `9200` | HTTPS (`http.p12`) | `verify=<elasticsearch-ca.pem>`; unauthenticated calls get `401` |
| Logstash → Elasticsearch | TLS (`ssl_enabled => true`, CA pinned) | Logstash output config + live ES ingest |
| Winlogbeat → Logstash Beats `5044` | TLS, `ssl.verification_mode: full` | Live CA-verified TLS handshake in the Phase 5 probe; `winlogbeat test output` |
| Browser / scripts → Kibana `5601` | HTTPS only (plain HTTP no longer served) | CA-verified `GET /api/status` in Phases 5–7 and the Kibana healthcheck (`--cacert`, no `-k`) |

- One project CA signs every server certificate. Certificates live under `phase-1\Sentinel AI\elasticsearch\config\certs\`: `elasticsearch\` (ES), `logstash\` (`logstash.crt` / `logstash.key` + CA copy) and `kibana\` (`kibana.crt` / `kibana.key` + `elasticsearch-ca.pem`). Keys and certificates are git-ignored; never share or commit them.
- `phase-1\Sentinel AI\enable_beats_tls.ps1` (run in an **Administrator** PowerShell) recreates Logstash with the TLS Beats input, restarts the Winlogbeat service and retries `winlogbeat test output` until the handshake succeeds. Both Winlogbeat configs (`winlogbeat.yml` for the service, `winlogbeat-standard.yml` for the non-admin fallback in `start_live_cni_agent.ps1`) use TLS.
- Limits: server-side TLS only (no Beats client certificates / mTLS), and the private CA has no CRL.
- **Kibana is now `https://localhost:5601`.** Import `elasticsearch-ca.pem` into the Windows *Trusted Root Certification Authorities* store to avoid the browser warning. For command-line checks on Windows use `curl.exe --ssl-revoke-best-effort --cacert "phase-1\Sentinel AI\elasticsearch\config\certs\kibana\elasticsearch-ca.pem" https://localhost:5601/api/status` (Schannel cannot check revocation for a CA without a CRL; chain and hostname are still verified).

---

### Least-privilege service accounts (Elasticsearch RBAC)

Each component authenticates with its own account instead of the `elastic` superuser. Roles are derived from the ES calls each component actually makes and are created by `scripts\es_least_privilege.py` (run once; it generates random passwords and stores them **only** in `phase-1\Sentinel AI\.env`; variable names are listed in `.env.example`).

| Account / role | Used by | Privileges |
|---|---|---|
| `sentinel_logstash_writer` | Logstash output | `index`/`create_index` on `sentinel-auth-*`, `sentinel-windows-*`; cluster `monitor`, `manage_index_templates` |
| `sentinel_ml_writer` | Phase 3 receiver + replay test | write/read/`maintenance` (refresh) on `sentinel-ml-alerts*` |
| `sentinel_ueba_writer` | Phase 4 `run_elk_pipeline.py` | read `sentinel-auth-*`, `sentinel-windows-*`; write `sentinel-insider-alerts*`; cluster `monitor` |
| `sentinel_compliance` | Phase 5 audit + container | read the 4 data indices; write `sentinel-compliance-*`; cluster `monitor` |
| `sentinel_dashboard_reader` | Phase 6 dashboard / aggregator | **read-only** on `sentinel-*`; cluster `monitor` |
| `sentinel_report_writer` | Phase 6 `generate_executive_report.py --push-es` | read `sentinel-*`; write only `sentinel-executive-reports*` |
| `kibana_system` | Kibana | built-in |
| `elastic` | admin scripts only (Kibana provisioning, Phase 7 verify harness, snapshots) | superuser |

- `scripts\test_least_privilege.py` checks every account with `_security/user/_has_privileges` (must-have and must-not-have privileges) and makes one real write attempt as the dashboard account, which must get **HTTP 403**. Latest result: **PASS** for all 6 accounts, dashboard write `403`, read `200` (`phase-7\reports\least_privilege_check.json`).
- The Phase 5 access-control evidence (`PR.AA-05`, `A.8.5`) now records the audit's own identity: `sentinel_compliance`, not superuser. Those controls were already `Compliant`; their status did not change.
- If the account variables are missing from `.env`, components fall back to `elastic` so a fresh clone still runs.

### Measured end-to-end latency (`phase-7\src\measure_latency.py`)

Single Windows 11 workstation, Docker Desktop ELK `9.5.2` (`phase-7\reports\latency_20261206T144504Z.json`):

| Metric | n | Median | p95 | Min | Max |
|---|---:|---:|---:|---:|---:|
| Phase 3 API inference per flow | 20 | `510.9 ms` | `640.2 ms` | `360.4 ms` | `954.1 ms` |
| Flow → ES indexed (receiver → API → ES ack) | 20 | `586.3 ms` | `741.8 ms` | `411.6 ms` | `1,054.9 ms` |
| ES indexing overhead (e2e − inference) | 20 | `80.3 ms` | `100.8 ms` | `46.2 ms` | `110.0 ms` |
| Phase 4 batch dry run (30 sessions, incl. Python start) | 5 | `8,487 ms` | `10,166 ms` | `8,143 ms` | `10,166 ms` |
| Phase 6 snapshot with live refresh | 20 | `7,008 ms` | `13,086 ms` | `4,478 ms` | `16,095 ms` |
| Phase 6 cached snapshot | 20 | `26.1 ms` | `40.5 ms` | `14.8 ms` | `43.9 ms` |

Docs become searchable within the 1 s index refresh interval after the ES ack. Known limit: during back-to-back live refreshes the dashboard cannot answer its 5 s Docker healthcheck, so a verify started at that moment can see 4/5 healthy containers.

### Unit tests & CI

- `tests\` — 38 offline unit tests (no ES / Docker / network): MITRE mapping (the 3 copies are byte-identical; key mappings; label variants), compliance `verify_evidence_ref` + precedence/capping + scores, `compute_posture` (incl. unknown-pillar renormalisation), `posture_sensitivity`, triage justification and the append-only audit log.
- Run locally without installing anything: `.\phase-6\.venv-phase6\Scripts\python.exe -m unittest discover -s tests -p "test_*.py"` (latest: `Ran 38 tests … OK`). With pytest: `python -m pytest tests -v`.
- `.github\workflows\ci.yml` runs the suite with Python 3.11 on every push / pull request.

### Elasticsearch snapshots (backup)

- Filesystem repository `sentinel_fs` (`path.repo`), bind-mounted from `phase-1\Sentinel AI\es-snapshots\` (git-ignored; contains index data).
- `powershell -ExecutionPolicy Bypass -File "D:\Sentinel_AI_Project\scripts\es_snapshot.ps1"` snapshots all `sentinel-*` indices and checks the status API; `-TestRestore` restores one index under a renamed `restored-check-*` name, compares counts and deletes only that copy (live indices are never restored over).
- First snapshot `sentinel-20261206t150531z`: `SUCCESS`, `147` indices, `147/147` shards, `0` failures, `328.5 MB`; renamed restore test `6 = 6` docs (`phase-7\reports\es_snapshot_sentinel-20261206t150531z.json`). Snapshots stay on the same disk; copying `es-snapshots\` off-host is still a manual step.
- The Elasticsearch compose healthcheck now verifies TLS with `--cacert` instead of `-k`; it takes effect the next time the Elasticsearch container is recreated.

## 1. Unified Folder Structure

```text
D:\Sentinel_AI_Project\
├── README.md                          # Unified startup, ports, environments & Kibana guide
├── phase-1\
│   └── Sentinel AI\                   # ELK Stack 9.5.2 (Docker Compose, TLS certs, .env, elasticsearch\data)
├── phase-2\
│   └── sentinel-ai-ml\                # CICIDS datasets, trained RF/XGBoost/DNN hybrid + multiclass models & .venv-team
├── phase-3\
│   ├── PHASE_3_TEAM_HANDOVER.md
│   └── sentinel-ai-inference\         # Real-time inference API (8000), Flow Receiver (8001), E2E replay test
├── phase-4\
│   ├── PHASE_4_GUIDE.md
│   ├── PHASE_4_TEAM_HANDOVER.md
│   ├── insider_threat.ipynb
│   ├── src\                           # UEBA V3 (Dual Baselines + Isolation Forest), SPEDIA benchmark, ELK push
│   └── .venv-phase4\                  # Python 3.9.13 environment
├── phase-5\
│   ├── PHASE_5_TEAM_HANDOVER.md
│   ├── compliance_audit.ipynb
│   ├── Dockerfile & docker-compose.yml# Compliance microservice container (port 8002)
│   ├── src\                           # Evidence collector, NIST CSF 2.0 + ISO 27001:2022 engine, API server
│   └── .venv-phase5\                  # Python 3.9.13 environment
├── phase-6\
│   ├── PHASE_6_TEAM_HANDOVER.md
│   ├── Dockerfile & docker-compose.yml# Unified Web Dashboard container (port 8080)
│   ├── src\                           # Multi-phase aggregator, 3-page PDF/HTML/MD generator, Kibana provisioner
│   ├── reports\                       # executive_security_report.{pdf,html,md}, charts PNG, summary JSON
│   └── .venv-phase6\                  # Python 3.9.13 environment
├── phase-7\
│   ├── FINAL_FYP_EVALUATION_AND_DEFENSE_REPORT.md
│   ├── src\run_e2e_evaluation.py      # Complete 7-module automated verification & benchmark harness
│   └── reports\                       # phase7_evaluation_report.{html,pdf}, charts PNG, evaluation JSON
├── verify_all_phases.ps1              # One-command full 7-phase live health & regression check
└── docs\                              # Roadmap docs, team guides, handover zips (phase-4-share.zip, phase-5-share.zip)
```

> [!NOTE]
> The earlier `C:` copies (`Desktop\phase-3`, `Desktop\phase-4`, `Desktop\phase-5`, `Downloads\Sentinel_AI project`) remain untouched as backups unless you choose to remove them to free `C:` disk space.

---

## 2. Python Environments (All 64-bit Python `3.9.13`)

All ML and ELK modules pin compatible **Python 3.9.13** libraries (`numpy==1.23.5`, `pandas==2.3.3`, `scikit-learn==1.6.1`, `joblib==1.5.3`) so `.pkl` artifacts load cleanly without `numpy._core` mismatches:

| Phase(s) | Environment Path | Key Packages |
|---|---|---|
| **Phase 2 & Phase 3** | `D:\Sentinel_AI_Project\phase-2\sentinel-ai-ml\.venv-team\Scripts\python.exe` | `tensorflow==2.10.1`, `xgboost==2.1.4`, `scikit-learn==1.6.1`, `numpy==1.23.5` |
| **Phase 4** | `D:\Sentinel_AI_Project\phase-4\.venv-phase4\Scripts\python.exe` | `scikit-learn==1.6.1`, `pandas==2.3.3`, `matplotlib==3.9.4`, `requests==2.32.5` |
| **Phase 5** | `D:\Sentinel_AI_Project\phase-5\.venv-phase5\Scripts\python.exe` | `pandas==2.3.3`, `PyYAML==6.0.2`, `matplotlib==3.9.4`, `requests==2.32.5` |
| **Phase 6** | `D:\Sentinel_AI_Project\phase-6\.venv-phase6\Scripts\python.exe` | `numpy==1.23.5`, `pandas==2.3.3`, `matplotlib==3.9.4`, `requests==2.32.5` |

---

## 3. Service & Port Map

| Service | Phase | Port | URL / Endpoint | Verification / Notes |
|---|---|---|---|---|
| **Elasticsearch** | Phase 1 | `9200` | `https://127.0.0.1:9200` | Verified HTTPS via `elasticsearch-ca.pem` (SAN: `127.0.0.1`, `elasticsearch` — **not** `localhost`) |
| **Logstash** | Phase 1 | `5044` | Beats (TLS) + `/logs/auth.log` | Ships auth & system logs to ES; Winlogbeat connects over CA-verified TLS |
| **Kibana** | Phase 1 | `5601` | `https://localhost:5601` | HTTPS only; login user `elastic` + password in `phase-1\Sentinel AI\.env` |
| **ML Inference API** | Phase 3 | `8000` | `http://127.0.0.1:8000/health` | `POST /predict`, `POST /predict/batch` |
| **Live Flow Receiver** | Phase 3 | `8001` | `http://127.0.0.1:8001/health` | `POST /flow` → `/predict` → `sentinel-ml-alerts` |
| **Compliance Audit API** | Phase 5 | `8002` | `http://127.0.0.1:8002/health` | `/audit/latest`, `POST /audit/run`, `/report` (`sentinel-compliance` container) |
| **Unified SOC Dashboard** | Phase 6 | `8080` | `http://127.0.0.1:8080` | Multi-phase UI, `/api/snapshot`, `/report/pdf`, `/report/html` (`sentinel-dashboard` container) |

---

## 4. Exact Startup Order (Windows PowerShell)

1. **Start Docker Desktop** and wait until the Docker engine is ready.

2. **Phase 1 — Start ELK Stack (Wait 3–5 minutes until all 3 containers are `(healthy)`):**
   ```powershell
   cd "D:\Sentinel_AI_Project\phase-1\Sentinel AI"
   docker compose up -d
   docker ps --format "table {{.Names}}\t{{.Status}}"
   ```

3. **Phase 2 & Phase 3 — Run Standalone E2E Replay Test (or Start Live Services):**
   ```powershell
   $Py3 = "D:\Sentinel_AI_Project\phase-2\sentinel-ai-ml\.venv-team\Scripts\python.exe"
   & $Py3 "D:\Sentinel_AI_Project\phase-3\sentinel-ai-inference\replay_e2e_test.py" --standalone --count 20
   ```
   *(To leave Phase 3 ports `8000` + `8001` running live: `cd "D:\Sentinel_AI_Project\phase-3\sentinel-ai-inference"; .\start_phase3.ps1`)*

4. **Phase 4 — Verify / Push UEBA Insider Alerts:**
   ```powershell
   cd "D:\Sentinel_AI_Project\phase-4"
   .\.venv-phase4\Scripts\python.exe .\src\run_elk_pipeline.py --mode health
   # Optional push:
   # .\.venv-phase4\Scripts\python.exe .\src\run_elk_pipeline.py --mode batch
   # .\.venv-phase4\Scripts\python.exe .\src\run_elk_pipeline.py --mode live-auth --hours 168
   ```

5. **Phase 5 — Run Compliance Audit + Start Container (`port 8002`):**
   ```powershell
   cd "D:\Sentinel_AI_Project\phase-5"
   .\.venv-phase5\Scripts\python.exe .\src\run_compliance_audit.py --push-es
   docker compose up -d --build
   Invoke-RestMethod http://127.0.0.1:8002/health
   ```
   Open **http://127.0.0.1:8002/report** for the HTML compliance dashboard.

6. **Phase 6 — Unified Dashboard & Automated Executive Report (`port 8080`):**
   ```powershell
   cd "D:\Sentinel_AI_Project\phase-6"
   .\.venv-phase6\Scripts\python.exe .\src\generate_executive_report.py --push-es
   .\.venv-phase6\Scripts\python.exe .\src\provision_kibana_dashboard.py
   docker compose up -d --build
   Invoke-RestMethod http://127.0.0.1:8080/health
   ```
   Open **http://127.0.0.1:8080** (Unified Dashboard), **http://127.0.0.1:8080/report/pdf** (3-page PDF), or **https://localhost:5601/app/dashboards#/view/sentinel-ai-unified-executive-v1** (Kibana Unified Dashboard).

7. **Phase 7 — Complete 7-Module E2E Verification (`verify_all_phases.ps1`):**
   ```powershell
   powershell -ExecutionPolicy Bypass -File "D:\Sentinel_AI_Project\verify_all_phases.ps1"
   ```
   Verifies all 5 Docker containers, TLS/auth/secret hygiene, SHA-256 model integrity, live Phase 3 replay, Phase 4 UEBA, Phase 5 compliance, Phase 6 dashboards, and live CNI workstation connectivity, generating `phase-7\reports\phase7_evaluation_report.html` and `.pdf`.

8. **Live CNI Host Monitoring (`start_live_cni_agent.ps1` — Winlogbeat 9.5.2 + Phase 4 Live Windows UEBA):**
   ```powershell
   # Standard PowerShell (System + Application + Windows PowerShell channels):
   powershell -ExecutionPolicy Bypass -File "D:\Sentinel_AI_Project\start_live_cni_agent.ps1" -Once

   # Run continuously (updates UEBA + Dashboard every 30s; run in Administrator PowerShell to also include Security 4624/4625 logons):
   powershell -ExecutionPolicy Bypass -File "D:\Sentinel_AI_Project\start_live_cni_agent.ps1"
   ```

---

## 5. Kibana Data Views (`https://localhost:5601`)

Sign in as `elastic` (password stored locally in `phase-1\Sentinel AI\.env` — **never share or commit `.env` or TLS keys**):

- `sentinel-auth-*` (`@timestamp`) — Phase 1 authentication events
- `sentinel-ml-alerts` (`@timestamp`) — Phase 3 network intrusion predictions
- `sentinel-insider-alerts` (`@timestamp`) — Phase 4 UEBA insider alerts *(use **Last 90 days** for sample batch)*
- `sentinel-compliance-controls` (`@timestamp`) & `sentinel-compliance-summary` (`@timestamp`) — Phase 5 compliance posture

---

## 6. Clean Shutdown (IMPORTANT)

> [!CAUTION]
> **NEVER run `docker compose down -v`!** Using `-v` or deleting `phase-1\Sentinel AI\elasticsearch\data` destroys indexed alert history.

Always stop cleanly without `-v`:
```powershell
powershell -ExecutionPolicy Bypass -File "D:\Sentinel_AI_Project\stop_live_cni_agent.ps1"
cd "D:\Sentinel_AI_Project\phase-6"; docker compose down
cd "D:\Sentinel_AI_Project\phase-5"; docker compose down
cd "D:\Sentinel_AI_Project\phase-1\Sentinel AI"; docker compose down
```
