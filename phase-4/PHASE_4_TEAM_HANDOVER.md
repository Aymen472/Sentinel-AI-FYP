# Sentinel-AI Phase 4 (Insider Threat Detection) — Team Handover & Setup Guide

**Module:** Phase 4 — Behavioral Insider Threat Detection (UEBA)  
**Target Runtime:** Windows 11 + Python `3.9.13` (`numpy 1.23.5`, `pandas 2.3.3`, `scikit-learn 1.6.1`, `joblib 1.5.3`)  
**Audience:** Team members who already have `phase-1`, `phase-2`, and `phase-3` in `Sentinel_AI project` and are adding `phase-4` for the first time.

---

## 1. What Is Module 4 (Phase 4)?

Phases 2 and 3 detect **network-level attacks** (79-feature packet/flow traffic), while Phase 1 collects **system and authentication logs** in ELK. **Phase 4 adds behavioral insider threat detection** — identifying unusual employee activity (late-night logins, excessive database queries, large file downloads, multi-IP/system spread, and sudden behavior spikes compared to a user's own history and job role).

It implements the complete Phase 4 pipeline:

```text
User Activity ──► Behavioral Features ──► Dual Baselines (Per-User + Role) ──► Isolation Forest + Baseline Rules ──► Risk Score (0–100) & Severity ──► Elasticsearch (sentinel-insider-alerts) & Kibana
```

---

## 2. Summary of Completed Work & Verified Results

Phase 4 has been built, evaluated on chronological zero-leakage splits (`Train Normal Only -> Validation -> Held-Out Test`), and verified live with Phase 1 Elasticsearch and Kibana:

1. **Real Public Dataset Validation (`SPEDIA 2025`, Zenodo record `15495572`, 72,250 SIEM events):**
   - Raw auditd/HTTP/email/file/device logs aggregated into `(user_id, 1h)` behavioral windows (excluding `Level`, `Description`, `Full_log`, and simulation metadata to prevent label leakage).
   - **Held-Out Test (`2025-03-26` to `2025-03-30`, 454 windows: 377 normal, 77 malicious):**
     - **Hybrid UEBA Risk Engine:** Accuracy **`92.51%`** | Precision **`83.08%`** | Recall **`70.13%`** | F1 **`0.7606`** | FPR **`2.92%`** | ROC-AUC **`0.9206`** | PR-AUC **`0.8254`**.
     - Outperforms rules alone (`17.77%` FPR, F1 `0.6286`) and Isolation Forest alone (`13.53%` FPR, F1 `0.6237`).

2. **Sentinel-AI Operational Model (10 Roadmap Features + Dual Baselines):**
   - Covers 100 employees across 4 roles (`intern`, `analyst`, `developer`, `db_admin`) over 90 days (`4,440` sessions) and 4 threat types (off-hours access, data exfiltration, lateral movement, and role-baseline drift).
   - **Held-Out Test (`Days 70–89`, 1,040 sessions: 900 normal, 140 suspicious):**
     - **Hybrid UEBA Risk Engine:** Accuracy **`97.98%`** | Precision **`93.43%`** | Recall **`91.43%`** | F1 **`0.9242`** | FPR **`1.00%`** | ROC-AUC **`0.9981`** | PR-AUC **`0.9872`**.
     - **5-Seed Stability (`42, 101, 202, 303, 404`):** F1 `0.9311 ± 0.0151` | FPR `1.42%` | ROC-AUC `0.9976`.
     - **Inference Speed:** `0.131 ms/session` in batch (`136.19 ms` for `1,040` sessions); single-session median `102.50 ms`.

3. **Role-Aware Scoring & Explainable Alerts:**
   - Every session receives a `0–100` `risk_score`, `ml_score`, `baseline_score`, `severity` (`none` <40, `low` 40–<65, `medium` 65–<85, `high` >=85), `alert` (`true`/`false`), and human-readable `reasons`.
   - For example, `95` database queries and `15` downloads stays **`none`** for a `db_admin`, while the same activity triggers a **`high`** alert for an `intern` because it violates both their personal and role baselines.

---

## 3. File-by-File Map (What Each File Does)

| Path inside `phase-4\` | What It Does |
|---|---|
| `src\baseline_features.py` | `DualBaselineTransformer`: learns per-user and peer-group (role) mean/std/percentiles + circular `sin`/`cos` login-hour deviations strictly from normal training data. |
| `src\insider_engine.py` | `InsiderThreatEngine`: combines quantile-calibrated Isolation Forest (`0–100`) and data-driven baseline rules into `risk_score`, `severity`, `reasons`, and ECS alert documents (`to_es_alert`). |
| `src\train_sentinel_v3.py` | Generates the 90-day multi-session operational dataset, trains and calibrates the operational model, runs 4-model ablation + 5-seed stability, and saves bundles/charts. |
| `src\download_spedia.py` | Downloads the open SPEDIA 2025 insider threat dataset (`logs_SPEDIA.csv`, ~43 MB) from Zenodo. |
| `src\train_spedia_benchmark.py` | Aggregates SPEDIA logs into `(user_id, 1h)` behavioral windows, trains/evaluates the real-data benchmark chronologically, and saves SPEDIA charts & evaluation JSON. |
| `src\eval_utils.py` | Shared evaluation helper computing Accuracy, Precision, Recall, F1, FPR, ROC-AUC, PR-AUC, and generating Confusion Matrix / PR-ROC / Risk Distribution PNG plots. |
| `src\run_elk_pipeline.py` | Connects Phase 4 to Phase 1 Elasticsearch over verified HTTPS (`--mode batch`, `--mode live-auth`, `--mode health`, and `--dry-run`). |
| `src\download_cert_r42.py` | Optional selective fetcher for CMU CERT r4.2 (requires an authenticated `HF_TOKEN` env var if used in the future). |
| `src\build_notebook.py` | Reproducible Python generator script that builds `insider_threat.ipynb`. |
| `insider_threat.ipynb` | Executed Jupyter notebook showing manifest info, both ablation tables, all 6 evaluation plots inline, and a live role-contrast scoring demo. |
| `models\` | Saved Python 3.9.13-compatible model bundles (`insider_model_bundle.pkl`, `spedia_bundle.pkl`), JSON baselines (`user_baselines.json`, `spedia_baselines.json`), and `model_manifest.json`. |
| `reports\` | Saved evaluation JSONs (`sentinel_v3_evaluation.json`, `spedia_evaluation.json`), 6 PNG charts, and `sample_elk_alerts.jsonl` (30 dry-run ECS alerts). |
| `data\sentinel_v3\` | Operational multi-session CSV (`sessions.csv`) and 30-row demo batch (`test_sample.csv`). |
| `requirements.txt` & `requirements-lock.txt` | Pinned Python `3.9.13` package versions matching Phases 2 and 3. |

---

## 4. How to Add `phase-4` Into Your Existing Project

Open **Windows PowerShell** (normal user) and set `$Project` to the unified project folder (`D:\Sentinel_AI_Project`, or change it if yours lives elsewhere):

```powershell
$Project = "D:\Sentinel_AI_Project"
Test-Path $Project
Get-ChildItem -LiteralPath $Project | Select-Object Name
```

Assuming `phase-4-share.zip` is in your `Downloads` folder, extract it directly into `$Project` so `phase-4` sits right beside `phase-1`, `phase-2`, and `phase-3`:

```powershell
Expand-Archive -LiteralPath (Join-Path $env:USERPROFILE "Downloads\phase-4-share.zip") -DestinationPath $Project -Force
```

*(If you received an unzipped `phase-4` folder instead of a zip, copy it directly into `$Project\phase-4`.)*

Verify the folder structure:

```powershell
cd (Join-Path $Project "phase-4")
Get-ChildItem -Name
```

**Expected:** You should see `data`, `models`, `reports`, `src`, `insider_threat.ipynb`, `requirements.txt`, and this guide inside `$Project\phase-4`.

---

## 5. Python 3.9.13 Environment Setup

> [!IMPORTANT]
> The saved models were created on **Python 3.9.13** with **`numpy==1.23.5`** and **`scikit-learn==1.6.1`** to match Phases 2 and 3. Do **not** load them with Python 3.12+ / NumPy 2.x (which causes `ModuleNotFoundError: No module named 'numpy._core'`).

### Option A (Recommended): Reuse Your Existing Phase 2 `.venv-team`
If you already set up `.venv-team` in `phase-2\sentinel-ai-ml`, verify it first:

```powershell
$Py = Join-Path $Project "phase-2\sentinel-ai-ml\.venv-team\Scripts\python.exe"
& $Py -c "import sys, numpy, pandas, sklearn, joblib, matplotlib, requests; print(sys.version.split()[0], numpy.__version__, pandas.__version__, sklearn.__version__, joblib.__version__)"
```

If it prints `3.9.13`, `1.23.5`, `1.6.1`, `1.5.3` with no error, use `$Py` for all commands below. *(To also run notebooks headless, install `nbformat==5.10.4 nbclient==0.10.0` if missing.)*

### Option B: Create a Dedicated Environment for `phase-4`
If you have not created Phase 2's environment yet, install **64-bit Python 3.9.13** (with the `py` launcher) and run inside `$Project\phase-4`:

```powershell
cd (Join-Path $Project "phase-4")
py -3.9 -m venv .venv-phase4
$Py = ".\.venv-phase4\Scripts\python.exe"
& $Py -m pip install --upgrade pip
& $Py -m pip install -r .\requirements.txt
& $Py -c "import sys, numpy, pandas, sklearn, joblib, matplotlib, requests; print(sys.version.split()[0], numpy.__version__, pandas.__version__, sklearn.__version__, joblib.__version__)"
```

**Expected:** `3.9.13 1.23.5 2.3.3 1.6.1 1.5.3`.

---

## 6. How to View Results & Run Live Alerts in Kibana

### A. View Pre-Generated Charts, Metrics, and Notebook (No Setup Needed)
- **Charts:** Open any PNG inside `phase-4\reports\` (`v3_confusion_matrix.png`, `v3_pr_roc_curves.png`, `v3_risk_distribution.png`, `spedia_confusion_matrix.png`, `spedia_pr_roc_curves.png`, `spedia_risk_distribution.png`).
- **Metrics:** Open `reports\sentinel_v3_evaluation.json` and `reports\spedia_evaluation.json`.
- **Notebook:** Copy `insider_threat.ipynb` to `insider_threat_copy.ipynb` before opening in VS Code or Jupyter (`& $Py -m notebook`) so the saved executed outputs stay untouched.

### B. Quick Offline Pipeline Test (No Docker Needed)
Verify both saved models load and score the 30 sample sessions offline:

```powershell
cd (Join-Path $Project "phase-4")
& $Py .\src\run_elk_pipeline.py --mode batch --dry-run
```

**Expected:** `"total_scored": 30`, `"alerts_triggered": 14`, and `"dry_run_output": "...\\reports\\sample_elk_alerts.jsonl"`.

### C. Push Live Alerts to Phase 1 Elasticsearch & View in Kibana
`src\run_elk_pipeline.py` automatically finds `..\phase-1\Sentinel AI` inside `$Project`, reads `ELASTIC_PASSWORD` from `.env`, and connects to **`https://127.0.0.1:9200`** using `elasticsearch\config\certs\kibana\elasticsearch-ca.pem` (matching the server certificate SAN `IP:127.0.0.1` / `DNS:elasticsearch`).

1. **Start Phase 1 ELK** (Docker Desktop must be running):
   ```powershell
   cd (Join-Path $Project "phase-1\Sentinel AI")
   docker compose up -d
   ```
   Wait **3–4 minutes** and confirm via `docker compose ps` that both **`sentinel-elasticsearch`** and **`sentinel-kibana`** show **`Up ... (healthy)`**.

2. **Push alerts and check Elasticsearch health:**
   ```powershell
   cd (Join-Path $Project "phase-4")
   & $Py .\src\run_elk_pipeline.py --mode batch
   & $Py .\src\run_elk_pipeline.py --mode live-auth --hours 168
   & $Py .\src\run_elk_pipeline.py --mode health
   ```
   **Expected:** `--mode health` returns `"index": "sentinel-insider-alerts"` and `"doc_count": 30` (or `31`+ if `sentinel-auth-*` has recent events).

3. **View in Kibana (`https://localhost:5601`):** *(HTTPS only — import `phase-1\Sentinel AI\elasticsearch\config\certs\kibana\elasticsearch-ca.pem` into Windows trusted roots to avoid the browser warning; for `curl.exe` use `--ssl-revoke-best-effort --cacert <that file>`)*
   - Sign in with `elastic` and your local `.env` password.
   - Go to **☰ → Analytics → Discover**.
   - Click the Data View dropdown → **Create data view**:
     - **Name:** `sentinel-insider-alerts`
     - **Index pattern:** `sentinel-insider-alerts`
     - **Timestamp field:** `@timestamp`
     - Click **Save data view to Kibana**.
   - Change the top-right time range from **Last 15 minutes** to **Last 90 days** and click **Refresh** *(sample test sessions use October 2026 timestamps)*.
   - Filter alerts in the search bar:
     ```text
     sentinel.alert: true
     ```
   - Click the diagonal expand icon (**`⤢`**) on any high-severity row (`event.severity: 3`) and open the **JSON** tab (or table page 2) to inspect `user.name`, `user.roles`, `sentinel.risk_score`, `sentinel.severity`, and `sentinel.reasons`.

---

## 7. Optional: Re-Run Training & Real SPEDIA Benchmark From Scratch

*(If you want to preserve the current model hashes and reports, work on a separate branch or back up `models\` and `reports\` first.)*

```powershell
cd (Join-Path $Project "phase-4")
& $Py .\src\train_sentinel_v3.py
& $Py .\src\download_spedia.py
& $Py .\src\train_spedia_benchmark.py
```

---

## 8. Troubleshooting Reference

| Issue | Reason | Fix |
|---|---|---|
| `ConnectionAbortedError: [WinError 10053]` | Elasticsearch container is still booting | Wait until `docker compose ps` shows `sentinel-elasticsearch` as `(healthy)`, then retry. |
| `SSLCertVerificationError` on `localhost` | Phase 1 certificate SAN lists `127.0.0.1` and `elasticsearch`, not `localhost` | Keep default `--es-url https://127.0.0.1:9200` (do not disable TLS verification). |
| `ReadTimeout` on first `--mode batch` | Creating the new index took slightly over 30s | Wait 10 seconds and run `--mode health` to confirm `doc_count` (re-run `--mode batch` if `0`). |
| Kibana Discover shows `0` hits | Default filter is `Last 15 minutes` while sample events use Oct 2026 dates | Switch time range to **Last 90 days** and click **Refresh**. |
| `ModuleNotFoundError: No module named 'numpy._core'` | Running `.pkl` files on Python 3.12+ / NumPy 2.x | Use the **Python 3.9.13** environment (`.venv-team` or `.venv-phase4`). |
