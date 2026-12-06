# Sentinel AI setup and testing guide

Windows laptop instructions for group members | Phases 1 to 5 | 27 November 2026

Follow the phases in order. This guide describes the existing project as a prototype. A fresh installation on another laptop has not been verified. Some commands may need troubleshooting; known gaps are stated below.

## 1 Before you begin

1. Copy the shared Sentinel_AI project folder to your laptop. The instructions below assume it is in Downloads. The full folder can be about 20 GB; allow additional space for tools and recreated environments.

1. Do not run copied .venv folders: their executables contain paths from the original laptop. Keep the original data, trained models, experiment manifests and test results unchanged.

1. Open File Explorer, find the folder, and confirm it contains phase-1, phase-2, phase-3, phase-4 and phase5. Open Windows PowerShell from the Start menu.

```powershell
$Project = Join-Path $env:USERPROFILE "Downloads\Sentinel_AI project"
Test-Path $Project
Get-ChildItem -LiteralPath $Project | Select-Object Name
```

If Test-Path says False, edit the first command to the exact folder location, for example $Project = "D:\Your folder\Sentinel_AI project". Re-enter $Project in each new PowerShell window. The prompt lines are commands; do not type the prompt itself.

## 2 Install the tools

1. Install Docker Desktop for Windows from https://www.docker.com/products/docker-desktop/ . Follow its Windows and WSL 2 instructions, restart if requested, then open Docker Desktop and wait for the engine to start.

1. Install 64-bit Python 3.9.13 from https://www.python.org/downloads/release/python-3913/ . Select the Python launcher during installation. The original model environment was Python 3.9.13; newer versions may not load the saved models.

1. Install Visual Studio Code from https://code.visualstudio.com/ and its Python and Jupyter extensions if you want to use the notebooks. Alternatively install Jupyter using the command below. Git is optional for the copied folder; install from https://git-scm.com/download/win if collaborating through GitHub.

1. For live packet capture only, install Npcap from https://npcap.com/ and the flow extractor dependencies. Winlogbeat is needed only for Windows event collection; use the matching 9.5.x Elastic release. Do not start live capture until the limitations in Phase 3 are understood.

```powershell
docker --version
docker compose version
py -3.9 --version
git --version
```

If a command is not recognized, finish installation and reopen PowerShell. docker compose version verifies the client; Docker Desktop must also be running. These installations and versions have not been tested on your friend’s laptop.

## 3 Create a fresh Python environment

1. Open PowerShell and set $Project as in section 1. Enter the Phase 2 folder and create a new environment with a new name, leaving the old .venv untouched.

```powershell
cd (Join-Path $Project "phase-2\sentinel-ai-ml")
py -3.9 -m venv .venv-team
.\.venv-team\Scripts\python.exe -m pip install --upgrade pip
.\.venv-team\Scripts\python.exe -m pip install -r requirements-lock.txt
.\.venv-team\Scripts\python.exe -m pip install notebook ipykernel requests
```

If package installation fails, save the complete error and stop: the copied lock file was not verified as a fresh installation. Do not replace versions at random when loading existing serialized models. Never run pip as administrator just to bypass a project error.

```powershell
.\.venv-team\Scripts\python.exe -c "import sys, numpy, pandas, sklearn, tensorflow, xgboost, joblib; print(sys.version); print(numpy.__version__, pandas.__version__, sklearn.__version__, tensorflow.__version__, xgboost.__version__)"
```

Expected: Python and library versions print with no traceback. This is an import check, not a model accuracy test.

## 4 Phase 1 Elastic and Windows logs

### 4.1 Check the supplied configuration

1. Open a new PowerShell window, set $Project, then enter the Phase 1 folder.

```powershell
cd (Join-Path $Project "phase-1\Sentinel AI")
Get-ChildItem -Force
docker compose version
```

The original folder may contain .env, certificates, an Elasticsearch data directory and private logs. These belong to the original installation. Do not upload or send passwords, private keys or logs into a group chat or GitHub. Use an isolated local installation and separate credentials. If your team intentionally shares a running server instead, ask its administrator for connection instructions.

1. Create a local .env only if it does not already exist. Open it in Notepad and replace every placeholder with your own values. KIBANA_ENCRYPTION_KEY must contain at least 32 characters. Keep the file private.

```powershell
if (-not (Test-Path .env)) { Copy-Item .env.example .env }
notepad .env
```

### 4.2 Certificates and passwords

This configuration requires elasticsearch/config/certs/elasticsearch/http.p12, elasticsearch/config/certs/kibana/elasticsearch-ca.pem and logstash/pipelines/elasticsearch-ca.pem. Both CA files must trust the CA that signed the server certificate. The server certificate must include the names elasticsearch and localhost. Do not assume certificates copied from another computer are appropriate.

A complete automated certificate bootstrap is not included. Follow Elastic’s certificate utility guide https://www.elastic.co/docs/reference/elasticsearch/command-line-tools/certutil or ask your administrator to provision certificates. The current elasticsearch.yml does not specify a keystore password; a protected keystore requires the corresponding Elasticsearch secure setting. The kibana_system password must also be set in Elasticsearch to match .env. Setting the environment variable alone does not set that account password. Existing Elasticsearch data preserves prior credentials; do not delete the data directory to make setup work.

1. Once those prerequisites are configured, validate and start the stack. This affects the local Docker installation; do not run it over an existing project using the same named containers and ports.

```powershell
docker compose config --quiet
docker compose up -d
docker compose ps
docker compose logs --tail 50 elasticsearch
docker compose logs --tail 50 logstash
```

Expected: Compose validation exits without an error, and services eventually show healthy. The first start can take time. Kibana is at https://localhost:5601. Kibana is HTTPS only: import `phase-1\Sentinel AI\elasticsearch\config\certs\kibana\elasticsearch-ca.pem` into the Windows Trusted Root Certification Authorities store to avoid the browser warning, and for command-line checks use `curl.exe --ssl-revoke-best-effort --cacert <that file> https://localhost:5601/api/status`. If TLS, passwords, ports or Docker fail, read the log and fix the indicated prerequisite; do not disable authentication or certificate verification.

### 4.3 Test authentication events

1. Create or inspect data/logs/auth.log in the Phase 1 folder. The file input expects one JSON object per line. Add a clearly marked test event only in your own test environment.

```powershell
New-Item -ItemType Directory -Force .\data\logs | Out-Null
$event = @{ timestamp=(Get-Date).ToUniversalTime().ToString("o"); username="test-user"; source_ip="192.0.2.10"; action="login"; status="success" } | ConvertTo-Json -Compress
Add-Content -LiteralPath .\data\logs\auth.log -Value $event
```

1. In Kibana open Discover, create a data view sentinel-auth-* with @timestamp, choose Last 15 minutes and refresh. Search for user.name: "test-user". Check event.dataset, event.action and event.outcome. A displayed event verifies this file input only.

For optional Windows event collection follow phase-1/Sentinel AI/WINDOWS_LOG_COLLECTION_GUIDE.md. Install Winlogbeat matching the Elastic version, copy the example configuration, run winlogbeat.exe test config -e and then winlogbeat.exe -e in an administrator PowerShell. Look for sentinel-windows-* in Kibana. This is a separate Beats-path test; it has not been independently verified on the new laptop.

## 5 Phase 2 models and saved data

1. Open phase-2/sentinel-ai-ml/runs/genis_expanded_capture_comparison_v3/README.md. It documents the current research experiment, frozen selection and results. The saved random forest, XGBoost and DNN files are in its models folder.

```powershell
cd (Join-Path $Project "phase-2\sentinel-ai-ml\runs\genis_expanded_capture_comparison_v3")
Get-ChildItem
Get-Content .\fresh_test_results.json
```

If train.jsonl and validation.jsonl are present in the full 20 GB copy, do not extract over them. If missing and current_flow_data.zip is available, extract it to a NEW empty directory, compare file hashes with CURRENT_FLOW_DATA.md, then copy the missing files only. Some full-folder copies may not include the later GitHub-share archive.

```powershell
Get-FileHash -Algorithm SHA256 .\train.jsonl, .\validation.jsonl, .\fresh_test.jsonl
```

Compare the hashes to the run manifest where available. The test has already been used and cannot be claimed as a fresh final test. Source-corresponded labels are not independently verified. Latest saved external results show 99.13% attack recall but 75.77% false-positive rate; this research candidate is not approved for live deployment. Avoid rerunning training or overwriting the frozen experiment while setting up.

## 6 Phase 3 inference and dashboard

1. In a new PowerShell window set $Project. Start the API with the Phase 2 environment created above. The API uses the earlier CICIDS hybrid, not the newer Phase 2 research candidate.

```powershell
$py = Join-Path $Project "phase-2\sentinel-ai-ml\.venv-team\Scripts\python.exe"
cd (Join-Path $Project "phase-3\sentinel-ai-inference")
& $py .\app.py
```

1. Keep that window open. In a second PowerShell window test the API:

```powershell
Invoke-RestMethod http://127.0.0.1:8000/health | Format-List
```

Expected: ready status and feature_count 79. This confirms model loading and API availability, not detection accuracy or live measurement compatibility. Stop the API with Ctrl+C in its own window. If it fails, capture the traceback; missing model artifacts, incompatible package versions or port 8000 in use are possible causes.

1. For Kibana, sign in to https://localhost:5601 once Phase 1 is running. Open the existing Sentinel dashboard if the copied Elasticsearch database has restored it; otherwise create a data view for the actual alert index. Choose a time range covering the events and refresh. A dashboard view proves only that indexed events are displayed.

Live capture instructions in phase-3/sentinel-ai-inference/flow-extractor/LIVE_PIPELINE.md contain the original laptop path and Wi-Fi adapter identifier. They must be changed for each laptop. The Python collector and existing model have not been proven numerically compatible. Family names, confidence and severity are prototype fields; do not interpret them as confirmed attack attribution. The saved offline and Logstash checks do not prove a new installation works end to end.

## 7 Phase 4 insider threat notebook

1. Open a new PowerShell window, set $Project, and start Jupyter from a copy of the Phase 4 notebook so the shared original and saved model files are preserved.

```powershell
cd (Join-Path $Project "phase-4")
Copy-Item .\insider_threat.ipynb .\insider_threat_team_copy.ipynb
& (Join-Path $Project "phase-2\sentinel-ai-ml\.venv-team\Scripts\python.exe") -m notebook
```

1. In the browser open the team copy. Select the matching Python kernel. Review the cells before running; cells may retrain models or write files. Run cells individually only in a separate working copy and record any error.

The current notebook is a synthetic prototype. Its threshold used notebook test data; it does not establish accuracy on real employees or integrate a real activity feed. Do not present its metrics as a real-world validation.

## 8 Phase 5 compliance notebook

1. Open PowerShell, set $Project, and make a working copy before starting Jupyter in phase5. Keep the original CSV and summary safe because notebook cells may overwrite output files.

```powershell
cd (Join-Path $Project "phase5")
Copy-Item .\compliance_audit.ipynb .\compliance_audit_team_copy.ipynb
& (Join-Path $Project "phase-2\sentinel-ai-ml\.venv-team\Scripts\python.exe") -m notebook
```

1. Open the copied notebook and review cells and outputs. Run only in a separate working directory after checking file-writing cells. Inspect evidence_input.csv, compliance_audit_results.csv and compliance_summary.json.

The saved compliance results are demonstration data with generated control states and hard-coded claims. They are not proof of NIST or ISO compliance. A real audit requires reviewed controls, real evidence and explicit unknowns.

## 9 Team testing checklist and troubleshooting

Record the laptop name, date, software versions, exact commands and pass/fail output. Never share passwords or private network captures in the test report.

- Docker Compose config parses and Phase 1 services become healthy.

- A test authentication event appears in sentinel-auth-*; test Winlogbeat separately if needed.

- Phase 2 model and data files exist; frozen manifests and hashes are preserved.

- Phase 3 /health responds and reports 79 inputs. Verify dashboard events separately.

- Phase 4 and 5 notebooks open in a working copy; record which cells ran and whether they changed files.

- Independent labeled-traffic accuracy, live feature equivalence and a complete five-phase end-to-end test remain pending.

Port already in use: identify the existing application before choosing a new port; update dependent configurations consistently. ModuleNotFoundError: confirm the correct Python executable and environment. Certificate or authentication errors: check the local CA, certificate names and matching account password. Path not found: check $Project and whether the full folder arrived. If a notebook or script references C:\Users\Faezah, it is a historical laptop-specific path and must be adapted carefully; some required external sources may not be in the copied folder.

For group editing, invite members to the private GitHub repository. Coordinate branches and pull requests, and never commit .env, private certificates, local logs or sensitive captures. The 20 GB copy and GitHub review copy are separate; edits in one do not automatically update the other.
