# Sentinel-AI Phase 4 (Insider Threat Detection) — Team Merge & Setup Guide

**Module Version:** UEBA V3 (`3.0.0`) | **Target Runtime:** Windows 11 + Python `3.9.13` (`numpy 1.23.5`, `pandas 2.3.3`, `scikit-learn 1.6.1`, `joblib 1.5.3`)  
**Purpose:** Step-by-step instructions for packaging `phase-4`, merging it into each teammate's existing `Sentinel_AI project` folder, verifying the saved models offline, and pushing live alerts into Phase 1 Elasticsearch & Kibana (`sentinel-insider-alerts`).

---

## Overview & What Is Included in Phase 4

This upgraded Phase 4 module replaces the earlier single-session V2 notebook prototype with a **Dual-Track Behavioral UEBA Pipeline** (`User Activity -> Behavioral Features -> Dual Baselines (Per-User + Role) -> Isolation Forest + Data-Driven Rules -> Weighted Risk Score (0–100) & Severity -> Elasticsearch / Kibana`):

- **Track A — Real Public Benchmark (`SPEDIA 2025`, Zenodo record `15495572`):**
  - 72,250 real/simulated SIEM/auditd/HTTP/email/file/device events aggregated into leak-free `(user_id, 1h)` behavioral windows (`Level`, `Description`, `Full_log`, and simulation tags excluded).
  - Chronological Held-Out Test (`2025-03-26` to `2025-03-30`, 454 windows: 377 normal, 77 malicious): **Accuracy `92.51%`**, **Precision `83.08%`**, **Recall `70.13%`**, **F1 `0.7606`**, **FPR `2.92%`**, **ROC-AUC `0.9206`**, **PR-AUC `0.8254`**.
- **Track B — Sentinel-AI V3 Operational Pipeline (10 Roadmap Features + Dual Baselines):**
  - 100 employees across 4 organizational roles (`intern`, `analyst`, `developer`, `db_admin`) with longitudinal multi-session histories and strict chronological `Train (Normal Only) -> Validation -> Held-Out Test` splits.
  - Chronological Held-Out Test (`Days 70–89`, 1,040 sessions: 900 normal, 140 suspicious): **Accuracy `97.98%`**, **Precision `93.43%`**, **Recall `91.43%`**, **F1 `0.9242`**, **FPR `1.00%`**, **ROC-AUC `0.9981`**, **PR-AUC `0.9872`**.
  - 5-Seed Stability: F1 `0.9311 ± 0.0151`, FPR `1.42%`, ROC-AUC `0.9976`.
- **Live Phase 1 ELK Integration (`src/run_elk_pipeline.py`):**
  - Pushes ECS-compatible JSON alerts (`user.name`, `user.roles`, `sentinel.risk_score`, `sentinel.ml_score`, `sentinel.baseline_score`, `sentinel.severity`, `sentinel.alert`, `sentinel.reasons`) to `sentinel-insider-alerts` over verified HTTPS.
- **Original V2 Archive (`legacy_v2_original/`):**
  - Preserves the original `insider_threat_v2_original.ipynb` and V2 `.pkl` artifacts untouched for traceability.

---

## Part 1 — For the Sender: Package `phase-4` Cleanly Before Sharing

> [!CAUTION]
> **Never share `.env`, private Phase 1 certificates, or local logs** in group chats or GitHub. Also **never send `.venv-phase4/`** — virtual environments contain laptop-specific paths and are ~200+ MB; every teammate creates their own on their machine.

Run this in PowerShell on the sender's laptop to stage a clean copy and create `phase-4-share.zip` on the Desktop (excluding `.venv-phase4`, `__pycache__`, `.ipynb_checkpoints`, and the 43 MB `logs_SPEDIA.csv` which teammates can re-download in 1 command via `download_spedia.py`):

```powershell
$Src = "C:\Users\IT STOCK\Desktop\phase-4"
$Stage = "$env:TEMP\phase-4-stage\phase-4"
if (Test-Path "$env:TEMP\phase-4-stage") { Remove-Item -Recurse -Force "$env:TEMP\phase-4-stage" }
robocopy $Src $Stage /E /XD .venv-phase4 __pycache__ .ipynb_checkpoints data\spedia data\cert_r42 | Out-Null
Compress-Archive -Path $Stage -DestinationPath "C:\Users\IT STOCK\Desktop\phase-4-share.zip" -Force
Remove-Item -Recurse -Force "$env:TEMP\phase-4-stage"
Get-Item "C:\Users\IT STOCK\Desktop\phase-4-share.zip" | Select-Object Name,@{n='MB';e={[math]::Round($_.Length/1MB,2)}}
```

Send **`phase-4-share.zip`** (along with this guide) to your group members.  
*(If using GitHub instead: commit everything except `.venv-phase4/`, `data/cert_r42/`, `data/spedia/`, `__pycache__/`, and `.ipynb_checkpoints/`, which are already listed in `.gitignore`.)*

---

## Part 2 — For Group Members: Merge `phase-4` Into Your Existing `Sentinel_AI project`

Open **Windows PowerShell** (normal user, not Administrator) and set `$Project` to where your `Sentinel_AI project` folder lives (edit the path if yours is on `D:` or another folder):

```powershell
$Project = Join-Path $env:USERPROFILE "Downloads\Sentinel_AI project"
Test-Path $Project
Get-ChildItem -LiteralPath $Project | Select-Object Name
```

### 2.1 Safely back up any older `phase-4` folder
Do **not** delete your older `phase-4` folder immediately in case it has local notes — rename it as a backup:

```powershell
$TargetPhase4 = Join-Path $Project "phase-4"
if (Test-Path $TargetPhase4) {
    $Stamp = Get-Date -Format "yyyyMMdd_HHmmss"
    Rename-Item -LiteralPath $TargetPhase4 -NewName "phase-4-old-backup-$Stamp"
}
```

### 2.2 Extract `phase-4-share.zip` into `$Project`
Assuming `phase-4-share.zip` is in your `Downloads` folder (adjust the `-LiteralPath` if you saved it elsewhere):

```powershell
Expand-Archive -LiteralPath (Join-Path $env:USERPROFILE "Downloads\phase-4-share.zip") -DestinationPath $Project -Force
```

*(If you received the unzipped `phase-4` folder instead of a zip, copy it cleanly using `robocopy "<path-to-new-phase-4>" "$TargetPhase4" /E /XD .venv-phase4 __pycache__ .ipynb_checkpoints`.)*

### 2.3 Verify merged folder structure
```powershell
cd (Join-Path $Project "phase-4")
Get-ChildItem -Name
Get-ChildItem .\models, .\reports, .\src, .\legacy_v2_original | Select-Object Name
```

**Expected:** You should see `src\`, `models\` (`insider_model_bundle.pkl`, `spedia_bundle.pkl`, `model_manifest.json`, `user_baselines.json`, `spedia_baselines.json`), `reports\`, `data\sentinel_v3\`, `legacy_v2_original\`, `insider_threat.ipynb`, `requirements.txt`, and `PHASE_4_GUIDE.md`.

---

## Part 3 — Python 3.9.13 Environment Setup (Choose Option A or B)

> [!IMPORTANT]
> The saved models were built on **Python 3.9.13** with **`numpy==1.23.5`** and **`scikit-learn==1.6.1`** to stay 100% compatible with Phases 2 and 3. Do **not** load them with Python 3.12+/NumPy 2.x (which causes `ModuleNotFoundError: No module named 'numpy._core'`).

### Option A (Recommended): Reuse Your Existing Phase 2 `.venv-team`
If you already created `.venv-team` in `phase-2\sentinel-ai-ml` following the main team guide, verify its versions first:

```powershell
$Py = Join-Path $Project "phase-2\sentinel-ai-ml\.venv-team\Scripts\python.exe"
& $Py -c "import sys, numpy, pandas, sklearn, joblib, matplotlib, requests; print(sys.version.split()[0], numpy.__version__, pandas.__version__, sklearn.__version__, joblib.__version__)"
```

If that prints `3.9.13`, `1.23.5`, `1.6.1`, `1.5.3` with no errors, you can use `$Py` directly for all commands below! (If `nbformat` or `nbclient` is missing and you want to execute notebooks headless, run `& $Py -m pip install nbformat==5.10.4 nbclient==0.10.0`.)

### Option B: Create a Dedicated Standalone Phase 4 Environment (`.venv-phase4`)
If you haven't set up Phase 2 yet (or want Phase 4 isolated), install **64-bit Python 3.9.13** (with the `py` launcher) and run inside `phase-4`:

```powershell
cd (Join-Path $Project "phase-4")
py -3.9 -m venv .venv-phase4
$Py = ".\.venv-phase4\Scripts\python.exe"
& $Py -m pip install --upgrade pip
& $Py -m pip install -r .\requirements.txt
& $Py -c "import sys, numpy, pandas, sklearn, joblib, matplotlib, requests; print(sys.version.split()[0], numpy.__version__, pandas.__version__, sklearn.__version__, joblib.__version__)"
```

**Expected:** `3.9.13 1.23.5 2.3.3 1.6.1 1.5.3` (no traceback).

---

## Part 4 — Quick Verification (Offline Dry-Run First — No Docker Needed)

Before touching Docker or Elasticsearch, verify the models and scoring pipeline work on your laptop:

### 4.1 Verify both saved model bundles load cleanly
```powershell
cd (Join-Path $Project "phase-4")
& $Py -c "import sys; sys.path.insert(0, 'src'); from insider_engine import InsiderThreatEngine; v3=InsiderThreatEngine.load('models/insider_model_bundle.pkl'); sp=InsiderThreatEngine.load('models/spedia_bundle.pkl'); print('V3:', v3.schema_name, v3.alert_threshold, len(v3.feature_cols)); print('SPEDIA:', sp.schema_name, sp.alert_threshold, len(sp.feature_cols))"
```

**Expected:**
- `V3: sentinel_v3 57.5 35`
- `SPEDIA: spedia_1h_window 62.5 57`

### 4.2 Run the ELK pipeline in `--dry-run` mode
```powershell
& $Py .\src\run_elk_pipeline.py --mode batch --dry-run
```

**Expected:** `"total_scored": 30`, `"alerts_triggered": 14`, and `"dry_run_output": "...\\reports\\sample_elk_alerts.jsonl"`.

### 4.3 Review the notebook safely on a working copy
If you want to open or re-run `insider_threat.ipynb` in Jupyter/VS Code, always work on a copy so the frozen executed outputs remain intact:

```powershell
Copy-Item .\insider_threat.ipynb .\insider_threat_team_copy.ipynb
```

---

## Part 5 — Live Phase 1 ELK & Kibana Integration

`src\run_elk_pipeline.py` automatically searches for `..\phase-1\Sentinel AI` (your merged `Sentinel_AI project\phase-1\Sentinel AI`) to read `ELASTIC_PASSWORD` from `.env` and verify HTTPS using `elasticsearch\config\certs\kibana\elasticsearch-ca.pem`. It connects to **`https://127.0.0.1:9200`** by default because the Phase 1 server certificate SAN lists `DNS:elasticsearch` and `IP:127.0.0.1` (not `localhost`).

### 5.1 Start Phase 1 and wait until containers are `(healthy)`
1. Start **Docker Desktop** and wait for **Engine running**.
2. Start the Phase 1 ELK stack:
   ```powershell
   cd (Join-Path $Project "phase-1\Sentinel AI")
   docker compose up -d
   docker compose ps
   ```
3. **Wait 3–4 minutes** and re-run `docker compose ps` until **`sentinel-elasticsearch`** and **`sentinel-kibana`** both show **`Up ... (healthy)`**.

### 5.2 Push Phase 4 alerts to Elasticsearch
Return to `phase-4` and run:

```powershell
cd (Join-Path $Project "phase-4")
& $Py .\src\run_elk_pipeline.py --mode batch
& $Py .\src\run_elk_pipeline.py --mode live-auth --hours 168
& $Py .\src\run_elk_pipeline.py --mode health
```

*(If your Phase 1 folder is in a non-standard location, append `--phase1-dir "D:\path\to\phase-1\Sentinel AI"`.)*

**Expected:**
- `--mode batch` → `"total_scored": 30`, `"alerts_triggered": 14`, `"errors": false`
- `--mode live-auth --hours 168` → indexes any recent `sentinel-auth-*` user login events
- `--mode health` → `"index": "sentinel-insider-alerts"`, `"doc_count": 30` (or `31`+)

### 5.3 View live alerts in Kibana (`https://localhost:5601`)

*(HTTPS only — import `phase-1\Sentinel AI\elasticsearch\config\certs\kibana\elasticsearch-ca.pem` into Windows trusted roots to avoid the browser warning; for `curl.exe` use `--ssl-revoke-best-effort --cacert <that file>`)*
1. Open **https://localhost:5601** and sign in (`elastic` + your local `.env` password).
2. Open **☰ → Analytics → Discover**.
3. Click the Data View dropdown → **Create data view**:
   - **Name:** `sentinel-insider-alerts`
   - **Index pattern:** `sentinel-insider-alerts`
   - **Timestamp field:** `@timestamp`
   - Click **Save data view to Kibana**.
4. Change the top-right time range from **Last 15 minutes** to **Last 90 days** and click **Refresh**. *(Sample V3 test events have October 2026 timestamps, so Last 15 minutes will look empty!)*
5. In the search bar, filter alerts:
   ```text
   sentinel.alert: true
   ```
6. Click the diagonal expand icon (**`⤢`**) on any **high-severity** row (`event.severity: 3`) and switch to the **JSON** tab (or page 2 of the table) to inspect `user.name`, `user.roles`, `sentinel.risk_score`, `sentinel.ml_score`, `sentinel.baseline_score`, `sentinel.severity`, and `sentinel.reasons`.

---

## Part 6 — Optional: Re-Run Full Training & Real SPEDIA Benchmark

Only run these if you want to reproduce training from scratch (use a separate git branch or back up `models/` and `reports/` first if you want to preserve the current manifest hashes):

```powershell
cd (Join-Path $Project "phase-4")

# Track B: Regenerate V3 dataset, retrain, run 5-seed stability & save bundle/charts
& $Py .\src\train_sentinel_v3.py

# Track A: Download logs_SPEDIA.csv (~43 MB from Zenodo) and run real benchmark
& $Py .\src\download_spedia.py
& $Py .\src\train_spedia_benchmark.py
```

*(Optional future benchmark: `src\download_cert_r42.py` supports selective ~85 MB CMU CERT r4.2 downloads if you accept the dataset terms on Hugging Face `nguynn/cert-insider-threat-datasets` and set `$env:HF_TOKEN`.)*

---

## Part 7 — Team Testing Checklist & Troubleshooting

Record each teammate's laptop name, date, and pass/fail status for:
- [ ] `phase-4` merged into `Sentinel_AI project\phase-4` (with old backup preserved if present)
- [ ] Python `3.9.13`, `numpy 1.23.5`, `sklearn 1.6.1`, `joblib 1.5.3` verified
- [ ] Both bundles (`insider_model_bundle.pkl`, `spedia_bundle.pkl`) load without error
- [ ] `run_elk_pipeline.py --mode batch --dry-run` produces 30 records / 14 alerts in `reports\sample_elk_alerts.jsonl`
- [ ] Phase 1 `sentinel-elasticsearch` & `sentinel-kibana` healthy, `--mode batch` + `--mode health` succeed
- [ ] Kibana `sentinel-insider-alerts` shows alerts (`Last 90 days`, `sentinel.alert: true`)

| Error / Symptom | Cause | Fix |
|---|---|---|
| `ConnectionAbortedError: [WinError 10053]` | Elasticsearch container is still booting (`health: starting`) | Wait 2–4 minutes until `docker compose ps` shows `sentinel-elasticsearch` as `(healthy)`, then retry. |
| `SSLCertVerificationError: certificate is not valid for 'localhost'` | Phase 1 cert SAN lists `127.0.0.1` and `elasticsearch`, not `localhost` | Use the default `--es-url https://127.0.0.1:9200` (do **not** pass `localhost` and do **not** disable TLS). |
| `requests.exceptions.ReadTimeout` on first `--mode batch` | Creating the new `sentinel-insider-alerts` index + shards exceeded 30s on cold disk | Wait 10 seconds and run `--mode health` — confirm `doc_count` is `30` (or re-run `--mode batch` once). |
| Kibana Discover shows `0` hits for `sentinel-insider-alerts` | Default time filter is `Last 15 minutes`, while `test_sample.csv` uses Oct 2026 dates | Change top-right time range to **Last 90 days** and click **Refresh**. |
| `ModuleNotFoundError: No module named 'numpy._core'` | Running saved `.pkl` models with Python 3.12+/NumPy 2.x instead of Python 3.9.13 | Always use `.venv-team` or `.venv-phase4` built on **Python 3.9.13 + NumPy 1.23.5**. |
| `ELASTIC_PASSWORD not found` or `elasticsearch-ca.pem not found` | Script run outside merged `Sentinel_AI project` layout | Pass `--phase1-dir "<path-to>\phase-1\Sentinel AI"` explicitly. |
