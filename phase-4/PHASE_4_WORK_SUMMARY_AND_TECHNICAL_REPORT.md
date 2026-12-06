# Sentinel-AI Module 4 (Phase 4) — Technical Work Summary & Evaluation Report

**Module Name:** Insider Threat Detection (User & Entity Behavior Analytics — UEBA V3)  
**Model Version:** `3.0.0` | **Runtime:** Python `3.9.13` (`numpy 1.23.5`, `pandas 2.3.3`, `scikit-learn 1.6.1`, `joblib 1.5.3`)  
**Workspace Path:** `C:\Users\IT STOCK\Desktop\phase-4\`  
**Date:** 30 November 2026

---

## 1. Executive Summary & Roadmap Alignment

Module 4 addresses behavioral insider threat detection — identifying unusual user activity (off-hours access, excessive database queries, abnormal downloads, lateral movement, and role-baseline drift) that sits outside network-packet intrusion detection (Phases 2 and 3).

Every stage defined in the **Sentinel-AI Phase 4 Roadmap** (`User Activity -> Behavior Features -> User Baseline -> Anomaly Detection -> Risk Score -> Alert`) is now implemented, evaluated without data leakage, and verified live against the Phase 1 Elasticsearch and Kibana stack:

| Roadmap Stage | Implemented Component | Status |
|---|---|---|
| **1. User Activity** | Dual-track input: real public **SPEDIA 2025** SIEM/auditd logs (72,250 events) + **Sentinel-AI V3** 90-day multi-session corpus (4,440 sessions across 100 employees) + live Phase 1 `sentinel-auth-*` ingestion | ✅ Verified |
| **2. Behavior Features** | All 10 roadmap features (`login_hour`, `is_weekend`, `failed_logins`, `db_queries`, `files_downloaded`, `unique_ips`, `session_duration_min`, `data_volume_mb`, `distinct_systems_accessed`, `off_hours_flag`) + 20 SPEDIA hourly window behavioral features | ✅ Verified |
| **3. User & Role Baseline** | `DualBaselineTransformer` (`src/baseline_features.py`): per-user z-scores, peer-group (role) z-scores, usage ratios, and circular `sin`/`cos` login-hour deviations fitted strictly on normal training data | ✅ Verified |
| **4. Anomaly Detection** | `StandardScaler` + `IsolationForest` (`n_estimators=250`, `max_samples=256`) paired with data-driven percentile/z-score baseline rules | ✅ Verified |
| **5. Risk Score & Severity** | `InsiderThreatEngine` (`src/insider_engine.py`): quantile-calibrated `ml_score` (0–100) + `baseline_score` (0–100) -> weighted `risk_score` (0–100) -> `severity` (`none`/`low`/`medium`/`high`) + human-readable `reasons` | ✅ Verified |
| **6. Alert & ELK Integration** | `src/run_elk_pipeline.py`: ECS JSON alert formatting and verified HTTPS bulk indexing into Phase 1 Elasticsearch (`sentinel-insider-alerts`), visually verified in Kibana Discover | ✅ Live Verified |

---

## 2. Evolution of Module 4 (`V1 -> V2 -> V3`)

During technical review of the earlier prototype (`legacy_v2_original/insider_threat_v2_original.ipynb`), five specific engineering and scientific gaps were identified and resolved in V3:

| Version | Design & Methodology | Key Outcome / Limitation Found | How V3 Resolved It |
|---|---|---|---|
| **V1 (Early Prototype)** | Synthetic data where all suspicious features spiked simultaneously (night + high queries + high downloads + multi-IP) | Unrealistic `100%` accuracy; trivially separable | Replaced in V2 with single-signal threat types; expanded in V3 to 4 distinct types including role-drift |
| **V2 (Original Notebook)** | 950 rows (`900` normal, `50` suspicious: Types A/B/C), unique `EMP_0000..EMP_0949` per row, `IsolationForest` + binary `OR` rules | 1. One row per user prevented per-user baselines.<br>2. Threshold & rules tuned on `y_test_ins` (test leakage, only 15 suspicious test samples).<br>3. `off_hours_flag == 1` OR-rule dropped precision to `28%` (72% false alarms).<br>4. Saved under Python `3.12.10` / `numpy._core` / `sklearn 1.9.1`, incompatible with Phase 2/3 (`Python 3.9.13`).<br>5. No ELK alert pipeline or Risk Score. | 1. 42+ longitudinal sessions per employee across 4 roles.<br>2. Strict chronological **Train (Normal Only) -> Validation -> Held-Out Test** splits.<br>3. Weighted `0–100` Risk Score + Severity tiers raised V3 precision to `93.43%` (`1.00%` FPR).<br>4. Rebuilt & pinned on `Python 3.9.13` (`numpy 1.23.5`, `sklearn 1.6.1`).<br>5. Added `src/run_elk_pipeline.py` -> `sentinel-insider-alerts`. |
| **V3 (Current Release)** | **Dual-Track UEBA:** Track A (**SPEDIA 2025** real dataset) + Track B (**Sentinel-AI V3** 10-feature pipeline) + `InsiderThreatEngine` + Live ELK | Meets proposal targets (`Acc >= 92%`, `FPR < 5%`) on both Track A (`92.51%` Acc, `2.92%` FPR) and Track B (`97.98%` Acc, `1.00%` FPR) | Complete modular codebase, executed notebook, and live Kibana verification |

---

## 3. System Architecture & Dual-Track Methodology

```text
Track A (Real Benchmark: SPEDIA 2025, 72,250 SIEM Events)
  logs_SPEDIA.csv ──► (user_id, 1h) Behavioral Aggregation (no Level/Description/Full_log)
                            │
                            ▼
Track B (Sentinel-AI V3 Operational Pipeline + Live Phase 1 ELK)
  10 Roadmap Features ──► DualBaselineTransformer (Per-User + Role Deviations)
  (or sentinel-auth-*)      │
                            ▼
                 StandardScaler + IsolationForest ──► ml_score (0–100)
                 Data-Driven Percentile/Z Rules   ──► baseline_score (0–100) + reasons
                            │
                            ▼
                 Weighted Risk Score (0–100) & Severity (none / low / medium / high)
                            │
                            ▼
                 Verified HTTPS Bulk Push (https://127.0.0.1:9200 + elasticsearch-ca.pem)
                            │
                            ▼
                 Elasticsearch (sentinel-insider-alerts) ──► Kibana Discover
```

### Dataset Selection Rationale (SPEDIA vs CMU CERT r4.2)
- **SPEDIA 2025 (Zenodo Record `15495572`, `logs_SPEDIA.csv`, `43.04 MB`):** Openly accessible without credentials, peer-reviewed 25-day cyber-exercise corpus (`2025-03-06` to `2025-03-30`) combining real participant MITRE ATT&CK insider actions with role-based benign simulation and CERT-derived background activity. Used as **Track A**.
- **CMU CERT r4.2 (`nguynn/cert-insider-threat-datasets`):** Gated on Hugging Face (`401 Unauthorized` without an authenticated `HF_TOKEN`), while the unauthenticated CMU Figshare archive (`r4.2.tar.bz2`) is `4.82 GB`. Optional selective downloader `src/download_cert_r42.py` (supporting `HF_TOKEN`) is retained for future extension.

---

## 4. Feature Engineering & Dual Baseline Engine (`src/baseline_features.py`)

`DualBaselineTransformer` fits statistics **strictly on normal training rows** (shrinking sparse-user means toward peer-group role means when `< 5` samples exist, preventing cold-start division explosions) and appends:

1. **Per-User Z-Score (`{col}_user_z`):** Clipped to `[-10, 20]` — measures how strongly a session deviates from that specific user's own history.
2. **Peer-Group / Role Z-Score (`{col}_role_z`):** Clipped to `[-10, 20]` — measures how strongly a session deviates from colleagues in the same role (`intern`, `analyst`, `developer`, `db_admin` in V3; modal activity role in SPEDIA).
3. **Smoothed Usage Ratio (`{col}_user_ratio`):** `(val + 0.5) / (max(user_mean, 0) + 0.5)`, clipped to `[0, 20]`.
4. **Circular Time Features:** `hour_sin`, `hour_cos`, `hour_dev_from_user`, and `hour_dev_from_role` (shortest clock distance in `[0, 12]` hours, solving V2's `23:00` vs `00:00` wrap-around bug).

**Why Dual Baselines Matter (Role-Drift Proof):** In `insider_threat.ipynb` live scoring, **`95` database queries and `15` downloads** produce `severity: "none"` for a `db_admin` (`EMP_0090`) whose peer baseline expects heavy DB usage, while the exact same activity triggers a **High Severity Alert** with exact baseline reasons for an `intern` (`EMP_0001`).

- **Track B Total Model Features:** `35` (`10` roadmap features + `21` user/role/ratio features + `4` circular hour features).
- **Track A Total Model Features:** `57` (`20` raw behavioral window counts/sizes + `33` user/role/ratio features + `4` circular hour features).

---

## 5. Hybrid Risk Scoring, Severity Tiers & Explainability (`src/insider_engine.py`)

`InsiderThreatEngine` eliminates V2's brittle binary `OR` flagging through three calibrated layers:

1. **Calibrated ML Score (`0–100`):** `-iso_forest.decision_function(X)` is mapped via piecewise linear interpolation across normal training quantiles (`p05, p50, p90, p99, p995, p999` -> `0, 15, 45, 75, 90, 100`).
2. **Data-Driven Baseline Rules (`0–100`):** Rule thresholds are learned automatically from normal training percentiles (e.g., `>= 99th` percentile of `*_user_z`, `*_role_z`, and `hour_dev_from_user`) rather than hand-guessed constants. Each triggered rule adds its weight (capped at `100`) and appends an explicit explanation string (e.g., `db_queries_above_user_baseline (4.82 vs 2.80)`).
3. **Weighted Risk Score & Severity Bands:**
   - `risk_score = clip(ml_weight * ml_score + baseline_weight * baseline_score, 0, 100)`
   - **Severity Tiers:** `none` (`< 40`), `low` (`40 to < 65`), `medium` (`65 to < 85`), `high` (`>= 85`).
   - `alert = risk_score >= alert_threshold` (calibrated strictly on Validation).
   - Output formatted as ECS-compliant JSON via `to_es_alert()` for Elasticsearch.

---

## 6. Zero-Leakage Evaluation & Verified Results

Both tracks enforce explicit runtime assertions confirming `train_max_time < val_min_time < test_min_time` and `train_labels.sum() == 0`.

### Track A — Real Public SPEDIA Dataset (`reports/spedia_evaluation.json`)
- **Splits:** Train Normal Only `791` windows (`2025-03-06` to `2025-03-19`, excluding `29` malicious windows) | Validation `443` windows (`39` malicious) | Held-Out Test `454` windows (`2025-03-26` to `2025-03-30`: `377` normal, `77` malicious).
- **Label Construction:** High-severity Wazuh alerts (`Level >= 10`) or `Multiple failed logins` (`Level`, `Description`, `Full_log`, and simulation flags strictly excluded from input features).
- **Validation-Tuned Parameters:** `ml_weight=0.4`, `baseline_weight=0.6`, `alert_threshold=62.5`.

| Model (Held-Out Test) | Accuracy | Precision | Recall | F1 | FPR | ROC-AUC | PR-AUC |
|---|---:|---:|---:|---:|---:|---:|---:|
| Data-Driven Rules Only | 82.82% | 49.62% | 85.71% | 0.6286 | 17.77% | 0.8915 | 0.7752 |
| Isolation Forest (Default) | 84.36% | 52.63% | 77.92% | 0.6283 | 14.32% | 0.8969 | 0.6666 |
| Isolation Forest (Val-Tuned) | 84.58% | 53.21% | 75.32% | 0.6237 | 13.53% | 0.8969 | 0.6666 |
| **Hybrid UEBA Risk Engine** | **92.51%** | **83.08%** | **70.13%** | **0.7606** | **2.92%** | **0.9206** | **0.8254** |

> **Key Takeaway:** On real SPEDIA logs, neither rules alone (`17.77%` FPR) nor Isolation Forest alone (`13.53%` FPR) meets the `< 5%` FPR proposal target. Combining Dual Baselines with Isolation Forest cuts FPR by ~5× to **`2.92%`** while achieving **`92.51%`** accuracy.

### Track B — Sentinel-AI V3 Operational Pipeline (`reports/sentinel_v3_evaluation.json`)
- **Splits:** Train Normal Only `2,400` sessions (`Days 0–49`, `0` malicious) | Validation `1,000` sessions (`Days 50–69`, `100` malicious) | Held-Out Test `1,040` sessions (`Days 70–89`, `900` normal, `140` suspicious).
- **Validation-Tuned Parameters:** `ml_weight=0.3`, `baseline_weight=0.7`, `alert_threshold=57.5`.

| Model (Held-Out Test) | Accuracy | Precision | Recall | F1 | FPR | ROC-AUC | PR-AUC |
|---|---:|---:|---:|---:|---:|---:|---:|
| Data-Driven Rules Only | 91.83% | 62.22% | 100.00% | 0.7671 | 9.44% | 0.9974 | 0.9749 |
| Isolation Forest (Default) | 96.54% | 84.21% | 91.43% | 0.8767 | 2.67% | 0.9927 | 0.9637 |
| Isolation Forest (Val-Tuned) | 96.92% | 90.91% | 85.71% | 0.8824 | 1.33% | 0.9927 | 0.9637 |
| **Hybrid UEBA Risk Engine** | **97.98%** | **93.43%** | **91.43%** | **0.9242** | **1.00%** | **0.9981** | **0.9872** |

- **Per-Threat-Type Recall (V3):** `type_B_exfiltration` **100.00%** (`35/35`, MeanRisk `97.21`) | `type_C_lateral_movement` **100.00%** (`35/35`, MeanRisk `97.80`) | `type_D_role_baseline_drift` **100.00%** (`35/35`, MeanRisk `98.09`) | `type_A_off_hours` **65.71%** (`23/35`, MeanRisk `63.42`).
- **5-Seed Stability (`42, 101, 202, 303, 404`):** F1 `0.9311 ± 0.0151`, Recall `95.14% ± 4.39%`, Precision `91.37%`, FPR `1.42%`, ROC-AUC `0.9976`.
- **Measured Inference Latency:** `136.19 ms` total for `1,040` sessions (**`0.131 ms/session`** batch); single-session median **`102.495 ms`** (p95 **`159.471 ms`**).

---

## 7. Live Phase 1 ELK & Kibana Integration (`src/run_elk_pipeline.py`)

End-to-end integration with the running Phase 1 Docker ELK stack (`Elasticsearch 9.5.2`, `Logstash 9.5.2`, `Kibana 9.5.2`) was executed and verified:

1. **Verified HTTPS Connection:** Uses `ELASTIC_PASSWORD` from Phase 1 `.env` and `elasticsearch/config/certs/kibana/elasticsearch-ca.pem` against `https://127.0.0.1:9200` (matching the Elasticsearch certificate's SAN `IP:127.0.0.1` / `DNS:elasticsearch` without disabling TLS verification).
2. **Dry-Run Verification:** `--mode batch --dry-run` produced `30` ECS JSONL documents (`14` alerts: `12` high, `1` medium, `3` low, `14` none) in `reports/sample_elk_alerts.jsonl`.
3. **Live Batch + Live Auth Indexing:**
   - `--mode batch` indexed all `30` V3 test sample sessions into `sentinel-insider-alerts`.
   - `--mode live-auth --hours 168` queried real Phase 1 `sentinel-auth-*` logs, scored `1` active authentication user session (`low` severity alert), and indexed it (`took_ms: 14015`, `errors: false`).
   - `--mode health` confirmed `"index": "sentinel-insider-alerts"`, `"doc_count": 31`, `"cluster": "yellow"`.
4. **Kibana Discover Verification:** Created data view `sentinel-insider-alerts` (`@timestamp`), filtered `sentinel.alert: true` over `Last 90 days`, and verified all `15` live alerts alongside expanded Document fields (`event.dataset: sentinel.insider_threat`, `sentinel.risk_score`, `sentinel.severity`, `sentinel.reasons`).

---

## 8. Complete File Inventory (`C:\Users\IT STOCK\Desktop\phase-4\`)

| Path | Role |
|---|---|
| `src/baseline_features.py` | Leak-free `DualBaselineTransformer` (per-user + role statistics & circular hour features) |
| `src/insider_engine.py` | `InsiderThreatEngine` (0–100 Risk Score, severity tiers, explainable reasons, ECS alert formatter) |
| `src/eval_utils.py` | Shared metrics (`Accuracy`, `Precision`, `Recall`, `F1`, `FPR`, `ROC-AUC`, `PR-AUC`) & matplotlib charts |
| `src/train_sentinel_v3.py` | Track B dataset generator, 3-way chronological training/calibration, ablation & 5-seed stability |
| `src/download_spedia.py` | Open Zenodo fetcher for `logs_SPEDIA.csv` (`43.04 MB`) |
| `src/train_spedia_benchmark.py` | Track A SPEDIA `(user_id, 1h)` aggregator, zero-leakage trainer & evaluation |
| `src/download_cert_r42.py` | Optional selective CMU CERT r4.2 downloader (`HF_TOKEN` support) |
| `src/run_elk_pipeline.py` | CLI connector (`--mode batch`, `live-auth`, `health`, `--dry-run`) to Phase 1 Elasticsearch |
| `src/build_notebook.py` | Reproducible generator for `insider_threat.ipynb` |
| `insider_threat.ipynb` | Clean, headlessly executed V3 + SPEDIA notebook (5/5 code cells passing, 0 errors) |
| `models/insider_model_bundle.pkl` | Saved Track B `InsiderThreatEngine` (`sha256: 82c453fb...`, Python 3.9.13 compatible) |
| `models/spedia_bundle.pkl` | Saved Track A `InsiderThreatEngine` for SPEDIA |
| `models/user_baselines.json`, `spedia_baselines.json` | Human-readable JSON exports of learned per-user & role baselines |
| `models/model_manifest.json` | Runtime versions, feature list, SHA-256 hash, and held-out V3 metrics |
| `reports/*.json`, `reports/*.png` | Evaluation JSONs, sample ELK JSONL, Confusion Matrices, PR/ROC & Risk Score Distribution charts |
| `legacy_v2_original/` | Untouched backup of original V2 notebook (`20,247` bytes) and V2 `.pkl` files |
| `PHASE_4_GUIDE.md` | Quick technical run & merge reference |
| `PHASE_4_TEAM_MERGE_AND_SETUP_GUIDE.md` | Full teammate packaging, merging, Python 3.9 setup, live ELK & troubleshooting guide |

---

## 9. Honest Limitations & Viva Defense Summary

1. **Why is `type_A_off_hours` recall `65.71%` while Types B/C/D are `100%`?**  
   Because `type_A_off_hours` changes *only* the login hour while keeping queries, downloads, IPs, and data volume normal. Setting a lower threshold to catch every single late-night login would re-introduce V2's alert fatigue (`72%` false positives). Instead, subtle off-hours events receive `low`/`medium` risk scores (`mean 63.42`) for analyst triage rather than flooding high-priority alerts.
2. **Why exclude `Level`, `Description`, and `Full_log` in SPEDIA?**  
   In SPEDIA, `Level` and `Description` are SIEM rule outputs that directly encode the ground-truth alert severity. Excluding them proves our behavioral model detects anomalies from *pure activity counts, multi-host spread, file changes, and user/peer deviations* rather than reading the answer column.
3. **What happens during `--mode live-auth` when `sentinel-auth-*` lacks DB/file columns?**  
   `run_elk_pipeline.py` derives `login_hour`, `is_weekend`, `failed_logins`, `unique_ips`, and `off_hours_flag` directly from live Elasticsearch authentication logs and safely imputes missing DB/file metrics with training global normal means so missing telemetry never triggers false anomalies.
4. **Are these results production certification?**  
   No — SPEDIA is a 25-day exercise corpus (`18` accounts) and Sentinel-AI V3 is a calibrated academic prototype. Production deployment requires multi-month enterprise telemetry across database, endpoint, and DLP sources plus periodic baseline retraining.
