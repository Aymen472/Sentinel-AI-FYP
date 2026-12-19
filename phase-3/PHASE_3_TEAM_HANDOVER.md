# Sentinel-AI Phase 3 (Real-Time AI Detection) — Team Handover & Setup Guide

**Module:** Phase 3 — Real-Time Network Flow Inference API & Elasticsearch Alert Pipeline  
**Location:** `phase-3\sentinel-ai-inference\`  
**Python Runtime:** Uses Phase 2's `.venv-team` (**Python 3.9.13**, `tensorflow 2.10.1`, `xgboost 2.1.4`, `scikit-learn 1.6.1`, `numpy 1.23.5`)

---

## 1. Architecture & Pipeline

```text
Network Flow JSON (79 CICIDS features or CICFlowMeter snake_case)
      │
      ▼
live_flow_receiver.py (http://127.0.0.1:8001/flow)
      ├──► flow_feature_map.py (normalizes/sanitizes 79 inputs)
      ├──► app.py (http://127.0.0.1:8000/predict)
      │        ├─ Binary Hybrid (CICIDSHybridEngine: RF 0.1 + XGB 0.1 + DNN 0.8, threshold 0.0201)
      │        ├─ Multiclass Family Hypothesis (xgboost_cicids_dev.pkl, 15 classes)
      │        └─ Risk Score (0–100), Severity (none/low/medium/high), Confidence, Threat Type
      └──► Verified HTTPS Index ──► Phase 1 Elasticsearch (https://127.0.0.1:9200/sentinel-ml-alerts)
                                          │
                                          ▼
                                   Kibana Discover & Sentinel Dashboard
```

---

## 2. File-by-File Map

| Path inside `phase-3\sentinel-ai-inference\` | Purpose |
|---|---|
| `flow_feature_map.py` | Maps direct 79 CICIDS columns or CICFlowMeter `snake_case` keys onto the exact 79-feature contract and sanitizes missing/non-finite numbers. |
| `app.py` | Thread-safe HTTP Inference API on port `8000` (`GET /health`, `POST /predict`, `POST /predict/batch`). Auto-discovers `phase-2\sentinel-ai-ml`. |
| `live_flow_receiver.py` | HTTP Receiver on port `8001` (`GET /health`, `POST /flow`) that maps flows, calls `/predict`, formats ECS alerts, and indexes into `sentinel-ml-alerts` via `elasticsearch-ca.pem`. |
| `replay_e2e_test.py` | End-to-end replay check sampling 20 balanced flows (`10` BENIGN + `10` diverse attacks) from `cicids_dev.csv`, verifying receiver → API → live Elasticsearch retrieval. |
| `start_phase3.ps1` | PowerShell helper launching both `app.py` (`8000`) and `live_flow_receiver.py` (`8001`). |
| `reports\phase3_live_e2e_report.json` | Saved output from the verified 20-flow live E2E replay run. |

---

## 3. How to Run Phase 3 Services Manually

Ensure **Phase 1 ELK** is running and healthy (`docker compose ps` in `phase-1\Sentinel AI`), and set `$Py` to Phase 2's `.venv-team`:

```powershell
$Py = "D:\Sentinel_AI_Project\phase-2\sentinel-ai-ml\.venv-team\Scripts\python.exe"
$env:PHASE2_ML_DIR = "D:\Sentinel_AI_Project\phase-2\sentinel-ai-ml"
```

### Option A: One-Command Standalone E2E Replay Test
Starts `app.py` + `live_flow_receiver.py`, replays 20 balanced flows into live `sentinel-ml-alerts`, verifies Elasticsearch retrieval, and stops cleanly:
```powershell
& $Py "D:\Sentinel_AI_Project\phase-3\sentinel-ai-inference\replay_e2e_test.py" --standalone --count 20
```

### Option B: Run API (`8000`) & Flow Receiver (`8001`) Live in Separate Windows
- **Window 1 (Inference API):**
  ```powershell
  cd "D:\Sentinel_AI_Project\phase-3\sentinel-ai-inference"
  & $Py .\app.py
  ```
- **Window 2 (Live Flow Receiver):**
  ```powershell
  cd "D:\Sentinel_AI_Project\phase-3\sentinel-ai-inference"
  & $Py .\live_flow_receiver.py --phase1-dir "D:\Sentinel_AI_Project\phase-1\Sentinel AI"
  ```
- **Window 3 (Verify `/health`):**
  ```powershell
  Invoke-RestMethod http://127.0.0.1:8000/health | Format-List
  Invoke-RestMethod http://127.0.0.1:8001/health | Format-List
  ```

---

## 4. Verified Live Replay Results (`phase3_live_e2e_report.json`)

- **API `/health`:** `status: ready`, `feature_count: 79`, `multiclass_loaded: true`
- **Replay Outcome (`test_batch_id: p3-e2e-efef5ba9f7`):**
  - `10 / 10` BENIGN flows predicted `BENIGN` (`severity: none`, `risk_score: 0.0–0.02`)
  - `10 / 10` ATTACK flows (`Bot`, `DDoS`, `DoS GoldenEye`, `DoS Hulk`, `DoS Slowhttptest`, `DoS slowloris`, `FTP-Patator`, `Heartbleed`, `Infiltration`, `PortScan`) detected (`severity: high`, `risk_score: 98.93–100.0`)
  - `20 / 20` documents verified back from live Elasticsearch index `sentinel-ml-alerts`
- **Measured Latency:** API median `497.64 ms` (`p95: 737.08 ms`); full Receiver→API→ES E2E median `590.36 ms` (`p95: 910.76 ms`).
- **After batch scoring (2026-12-19, laptop with the full stack running):** API median `78 ms` for one client (before: `669 ms`); with Elasticsearch writes `9.8` flows/s for 4 clients (before: `1.2`). Reports: `phase-7/reports/throughput_20261219T*`.

---

## 5. View Live Alerts in Kibana (`https://localhost:5601`)

*(HTTPS only — import `phase-1\Sentinel AI\elasticsearch\config\certs\kibana\elasticsearch-ca.pem` into Windows trusted roots to avoid the browser warning; for `curl.exe` use `--ssl-revoke-best-effort --cacert <that file>`)*

1. Open **☰ → Analytics → Discover**.
2. Select (or create) data view **`sentinel-ml-alerts`** (`@timestamp`).
3. Set time range to **Last 1 hour** and search:
   ```text
   sentinel.test_run: true
   ```
   *(Or `sentinel.alert: true` to view high-severity alerts only!)*
4. Click **`⤢`** on any event to inspect `sentinel.prediction`, `sentinel.risk_score`, `sentinel.severity`, `sentinel.family_hypothesis`, and `sentinel.model_scores`.

---

## 6. Important Prototype Notes & Limitations

- **Live Packet Capture Unit Warning:** As documented in `PROJECT_ROADMAP_STATUS.md`, live Python `cicflowmeter` exports flow duration in seconds while CICIDS2017 training data uses microseconds (35/79 fields differ numerically). Live raw Wi-Fi capture is not numerically equivalent to the offline CICIDS training contract; `replay_e2e_test.py` uses CICIDS-contract flows to verify the live inference and ELK pipeline cleanly.
- **Prototype Fields:** `confidence`, `risk_score`, `severity`, and `family_hypothesis` are prototype display/triage fields derived from uncalibrated model scores, not validated attack attribution.
