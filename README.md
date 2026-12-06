# Sentinel-AI Unified Project (`D:\Sentinel_AI_Project`)

**AI-Driven Threat Detection, Insider UEBA, Real-Time Inference & Automated Compliance Auditing Platform**  
*(Final Year Project — Phases 1 through 5 Consolidated & Live-Verified)*

---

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
| **Logstash** | Phase 1 | `5044` | Beats / Filebeat + `/logs/auth.log` | Ships auth & system logs to ES |
| **Kibana** | Phase 1 | `5601` | `http://localhost:5601` | Login user `elastic` + password in `phase-1\Sentinel AI\.env` |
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
   & $Py "D:\Sentinel_AI_Project\phase-3\sentinel-ai-inference\replay_e2e_test.py" --standalone --count 20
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
   Open **http://127.0.0.1:8080** (Unified Dashboard), **http://127.0.0.1:8080/report/pdf** (3-page PDF), or **http://localhost:5601/app/dashboards#/view/sentinel-ai-unified-executive-v1** (Kibana Unified Dashboard).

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

## 5. Kibana Data Views (`http://localhost:5601`)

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
