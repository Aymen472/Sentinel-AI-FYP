# Sentinel-AI Phase 6 (Unified Dashboard & Executive Reporting) — Handover Guide

**Module:** Phase 6 — Cross-Phase SOC & Executive Dashboard + Automated Multi-Format Reporting  
**Location:** `D:\Sentinel_AI_Project\phase-6`  
**Live Endpoints:** `http://127.0.0.1:8080` (`sentinel-dashboard` container) & Kibana `Sentinel-AI Unified Executive Dashboard (Phases 1-5)`

---

## 1. What Phase 6 Delivers

1. **Multi-Phase Live Telemetry Aggregator (`src\aggregator.py`):**
   - Queries live Elasticsearch over verified HTTPS (`elasticsearch-ca.pem`) as the **read-only** `sentinel_dashboard_reader` account (`SENTINEL_DASHBOARD_ES_*` in `phase-1\Sentinel AI\.env`; its write attempts get `HTTP 403`). `generate_executive_report.py --push-es` uses `sentinel_report_writer` (write only `sentinel-executive-reports*`); `provision_kibana_dashboard.py` uses `elastic` (Kibana admin). Missing variables fall back to `elastic`.
   - Measured (2026-12-06, `phase-7\reports\latency_20261206T144504Z.json`): live-refresh `/api/snapshot?refresh=1` median `7,008 ms` / p95 `13,086 ms`, cached snapshot median `26.1 ms` (n=20). During back-to-back refreshes the container can miss its 5 s healthcheck.
   - Unit tests for `compute_posture`, `posture_sensitivity`, `_triage_justified` / `save_triage_entry` live in `tests\test_posture_and_triage.py` (run with the suite: `Ran 38 tests … OK`).
   - Uses `.keyword` aggregations across `sentinel-auth-*`, `sentinel-windows-*`, `sentinel-ml-alerts`, `sentinel-insider-alerts`, and latest `sentinel-compliance-summary`.
   - Separates replay flows (`sentinel.test_run: true`), synthetic UEBA batches, and `Insufficient evidence` manual compliance controls with explicit provenance labels.
   - Reads Phase 2 (`hybrid_results.json`), Phase 3 (`phase3_live_e2e_report.json`), Phase 4 (`spedia_evaluation.json` + `sentinel_v3_evaluation.json`), and Phase 5 (`compliance_summary.json`).

2. **Automated Executive Report Generator (`src\report_generator.py` & `src\generate_executive_report.py`):**
   - Generates 5 synchronized artifacts in `reports\`:
     - `executive_summary.json`
     - `executive_overview_charts.png` (2×2 analytics visual)
     - `executive_security_report.pdf` (3-page presentation-ready PDF)
     - `executive_security_report.html` (standalone printable HTML with embedded charts)
     - `executive_security_report.md` (thesis-ready Markdown summary)
   - `--push-es` indexes a summary snapshot into `sentinel-executive-reports`.

3. **Live Unified Web Dashboard (`src\app.py` on port `8080` & Docker `sentinel-dashboard`):**
   - Tabs: **Executive Overview**, **Phase 3: Network AI**, **Phase 4: Insider UEBA**, **Phase 5: Compliance**, **Phases 1–2: Platform & ML Governance**.
   - Also: **Phase 7: Verification** and **MITRE ATT&CK** tabs (analyst-defined mapping `sentinel-attack-map-1.0`, not vendor-validated; `14` techniques across `10` tactics).
   - **Verified 2026-12-06:** Security Posture `66.2/100`, Grade `C`, risk `HIGH` (raw `71.2` − `5.0` MFA penalty, `PR.AA-03`); Operational Health `100.0`. Pillars: Platform `100.0`, Network `73.1`, Insider `37.0`, Compliance `78.9`. ±20% sensitivity range `63.4`–`68.9` (grade can move C↔D, not stable). *(Was `65.4` earlier the same day while `A.8.20` was Partially compliant, before the Beats/Kibana TLS fix.)* Alert closure needs analyst name + ≥10-char justification (`HTTP 400` otherwise), logged to `alert_triage_audit.jsonl`; unknown pillars are excluded when ES is unreachable and `score_completeness_pct` is shown.
   - Routes: `/`, `/health`, `/api/snapshot`, `POST /api/report/generate`, `/report/pdf`, `/report/html`, `/report/md`, `/report/chart.png`.

4. **Consolidated Kibana Executive Dashboard (`src\provision_kibana_dashboard.py`):**
   - Provisions **`Sentinel-AI Unified Executive Dashboard (Phases 1-5)`** (`sentinel-ai-unified-executive-v1`) with 6 Lens panels across Phases 1, 3, 4, and 5 (`https://localhost:5601/app/dashboards#/view/sentinel-ai-unified-executive-v1`).

---

## 2. Quick Commands (Windows PowerShell)

```powershell
# 1) Generate PDF/HTML/MD/PNG/JSON reports & push executive summary to ES:
cd "D:\Sentinel_AI_Project\phase-6"
.\.venv-phase6\Scripts\python.exe .\src\generate_executive_report.py --push-es

# 2) Provision / refresh unified Kibana dashboard (requires Phase 1 Kibana healthy):
.\.venv-phase6\Scripts\python.exe .\src\provision_kibana_dashboard.py

# 3) Start / rebuild Phase 6 Docker container (requires Phase 1 sentinelai_default network running):
docker compose up -d --build
Invoke-RestMethod http://127.0.0.1:8080/health
```

Open in browser:
- **Unified Dashboard:** `http://127.0.0.1:8080`
- **Executive PDF:** `http://127.0.0.1:8080/report/pdf`
- **Kibana Unified Dashboard:** `https://localhost:5601/app/dashboards#/view/sentinel-ai-unified-executive-v1`
