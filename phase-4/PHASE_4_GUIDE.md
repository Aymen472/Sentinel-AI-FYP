# Sentinel-AI Phase 4 — Insider Threat Detection Module (UEBA V3)

**Location:** `D:\Sentinel_AI_Project\phase-4`  
**Runtime Compatibility:** Python `3.9.13` | NumPy `1.23.5` | pandas `2.3.3` | scikit-learn `1.6.1` | joblib `1.5.3` (matches Phase 2 & Phase 3 `.venv-team`)

---

## 1. What Was Upgraded from V2 -> V3

1. **Original Backup Preserved:** Original `insider_threat_v2_original.ipynb` (20,247 bytes) and V2 `.pkl` files are safely archived in `legacy_v2_original/`.
2. **Per-User + Peer-Group (Role) Baselines (`src/baseline_features.py`):**
   - Replaced one-row-per-user data (`EMP_0000`..`EMP_0949`) with longitudinal multi-session histories across 100 employees and 4 roles (`intern`, `analyst`, `developer`, `db_admin`).
   - Computes per-user z-scores, role (peer-group) z-scores, usage ratios, and circular login-hour deviations (`sin`/`cos` + shortest clock distance).
3. **Zero Data Leakage:**
   - Replaced test-set threshold tuning with a strict chronological 3-way split: **Train (Normal Only) -> Validation (Threshold & Weight Calibration) -> Held-Out Test (Evaluated Once)**.
   - Fixed V2's cross-split `full_data.std()` noise leak and removed broken debug cells.
4. **Weighted Risk Score (0–100), Severity Tiers & Explainability (`src/insider_engine.py`):**
   - Replaced V2's brittle binary `OR` rules (which yielded 28% precision / 72% false alarms) with a calibrated ML anomaly score (`0–100`) combined with data-driven percentile/z-score baseline rules.
   - Outputs `risk_score`, `ml_score`, `baseline_score`, `severity` (`none` <40, `low` 40–<65, `medium` 65–<85, `high` >=85), `alert` (bool), and human-readable `reasons`.
5. **Real Public Benchmark Added (Track A — SPEDIA) + Operational Pipeline (Track B — Sentinel-AI V3):**
   - Evaluates the same `DualBaselineTransformer` + `InsiderThreatEngine` on the open **SPEDIA 2025** dataset (`Zenodo 15495572`) alongside Sentinel-AI's 10 roadmap features.
6. **Live Phase 1 ELK Integration (`src/run_elk_pipeline.py`):**
   - Pushes ECS-formatted alerts to Elasticsearch (`sentinel-insider-alerts`) with verified HTTPS (`elasticsearch-ca.pem` + `.env`).

---

## 2. Why SPEDIA Was Chosen for Track A (and Optional CERT r4.2 Status)

- **CMU CERT r4.2 (`nguynn/cert-insider-threat-datasets` on Hugging Face):** Returned `401 Unauthorized` (`gated: auto` requires an authenticated Hugging Face user token), and the unauthenticated CMU Figshare archive (`r4.2.tar.bz2`) is `4.82 GB`. `src/download_cert_r42.py` supports `HF_TOKEN` if you ever want to pull CERT r4.2 selectively (~85 MB) in the future.
- **SPEDIA (Zenodo `15495572`, `logs_SPEDIA.csv`, 43.04 MB):** Openly downloadable without credentials, peer-reviewed 2025 insider threat dataset combining real MITRE ATT&CK participant exercises and simulated role-based behavior across 72,250 SIEM/auditd/HTTP/email/file/device events.

---

## 3. Verified Evaluation Results (Untouched Held-Out Test Sets)

### Track A: Real SPEDIA Dataset (`2025-03-26` to `2025-03-30`, 454 hourly user windows: 377 normal, 77 malicious)
Purely behavioral `(user_id, 1h)` window features — `Level`, `Description`, `Full_log`, and simulation tags excluded to guarantee zero leakage.

| Model | Accuracy | Precision | Recall | F1 | FPR | ROC-AUC | PR-AUC |
|---|---:|---:|---:|---:|---:|---:|---:|
| Data-Driven Rules Only | 82.82% | 49.62% | 85.71% | 0.6286 | 17.77% | 0.8915 | 0.7752 |
| Isolation Forest (Default) | 84.36% | 52.63% | 77.92% | 0.6283 | 14.32% | 0.8969 | 0.6666 |
| Isolation Forest (Val-Tuned) | 84.58% | 53.21% | 75.32% | 0.6237 | 13.53% | 0.8969 | 0.6666 |
| **Hybrid UEBA Risk Engine** | **92.51%** | **83.08%** | **70.13%** | **0.7606** | **2.92%** | **0.9206** | **0.8254** |

### Track B: Sentinel-AI V3 10-Feature Pipeline (`Days 70–89`, 1,040 sessions: 900 normal, 140 suspicious)

| Model | Accuracy | Precision | Recall | F1 | FPR | ROC-AUC | PR-AUC |
|---|---:|---:|---:|---:|---:|---:|---:|
| Data-Driven Rules Only | 91.83% | 62.22% | 100.00% | 0.7671 | 9.44% | 0.9974 | 0.9749 |
| Isolation Forest (Default) | 96.54% | 84.21% | 91.43% | 0.8767 | 2.67% | 0.9927 | 0.9637 |
| Isolation Forest (Val-Tuned) | 96.92% | 90.91% | 85.71% | 0.8824 | 1.33% | 0.9927 | 0.9637 |
| **Hybrid UEBA Risk Engine** | **97.98%** | **93.43%** | **91.43%** | **0.9242** | **1.00%** | **0.9981** | **0.9872** |

- **Per-Threat-Type Recall (V3):** `type_B_exfiltration` **100.0%** | `type_C_lateral_movement` **100.0%** | `type_D_role_baseline_drift` **100.0%** | `type_A_off_hours` **65.71%** (intentionally subtle single-signal night shift).
- **5-Seed Stability (V3):** F1 `0.9311 ± 0.0151`, Recall `95.14% ± 4.39%`, Precision `91.37%`, FPR `1.42%`, ROC-AUC `0.9976`.
- **Latency (V3):** `0.131 ms/session` in batch (`136.19 ms` for 1,040 sessions); single-session median `102.50 ms` (p95 `159.47 ms`).

---

## 4. Honest Limitations (For FYP Viva Defense)

1. **SPEDIA Scope:** SPEDIA is a 25-day exercise corpus where high-severity labels (`Level >= 10` + `Multiple failed logins`) mostly reflect explicit command bursts and brute-force attempts rather than subtle long-term social engineering.
2. **Sentinel-AI V3 Scope:** V3 uses synthetic multi-session data calibrated to 4 organizational roles; real enterprise baselines require historical organization logs over several weeks.
3. **Auth-Only Telemetry Imputation:** In `--mode live-auth`, `sentinel-auth-*` provides login timing, failed attempts, and source IPs, while DB/file telemetry defaults to global normal means until database/file audit logs are connected.

---

## 5. Exact Commands to Run & Verify

### Re-run Training & Evaluation
```powershell
cd "D:\Sentinel_AI_Project\phase-4"
.\.venv-phase4\Scripts\python.exe .\src\train_sentinel_v3.py
.\.venv-phase4\Scripts\python.exe .\src\download_spedia.py
.\.venv-phase4\Scripts\python.exe .\src\train_spedia_benchmark.py
```

### Dry-Run ELK Alert Generation (No Docker Needed)
```powershell
.\.venv-phase4\Scripts\python.exe .\src\run_elk_pipeline.py --mode batch --dry-run
```

### Push Live Alerts to Phase 1 Elasticsearch & View in Kibana
1. Start Docker Desktop and start Phase 1:
   ```powershell
   cd "D:\Sentinel_AI_Project\phase-1\Sentinel AI"
   docker compose up -d
   ```
2. Push the 30 scored test sessions (or live `sentinel-auth-*` sessions) to **`sentinel-insider-alerts`** (uses `https://127.0.0.1:9200` by default to match the Phase 1 Elasticsearch TLS certificate SAN):
   ```powershell
   cd "D:\Sentinel_AI_Project\phase-4"
   .\.venv-phase4\Scripts\python.exe .\src\run_elk_pipeline.py --mode batch
   .\.venv-phase4\Scripts\python.exe .\src\run_elk_pipeline.py --mode health
   ```
   *(Optional for live auth logs from Phase 1: `.\.venv-phase4\Scripts\python.exe .\src\run_elk_pipeline.py --mode live-auth --hours 48`)*
3. In Kibana (`https://localhost:5601`), open **Discover -> Create data view**: *(HTTPS only — import `phase-1\Sentinel AI\elasticsearch\config\certs\kibana\elasticsearch-ca.pem` into Windows trusted roots to avoid the browser warning; for `curl.exe` use `--ssl-revoke-best-effort --cacert <that file>`)*
   - **Name / Index pattern:** `sentinel-insider-alerts`
   - **Timestamp field:** `@timestamp`
   - Inspect `sentinel.risk_score`, `sentinel.severity`, `sentinel.alert`, `sentinel.reasons`, and `user.name`.

---

## 6. Unified Location Note

Phase 4 is consolidated under `D:\Sentinel_AI_Project\phase-4` alongside `phase-1`, `phase-2`, `phase-3`, and `phase-5`, so `run_elk_pipeline.py` automatically discovers `..\phase-1\Sentinel AI`.
*(Use `..\phase-2\sentinel-ai-ml\.venv-team` or local `.venv-phase4` — both run pinned 64-bit Python 3.9.13 packages.)*
