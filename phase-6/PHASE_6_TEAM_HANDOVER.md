# Sentinel-AI Phase 6 (Unified Dashboard & Executive Reporting) — Handover Guide

**Module:** Phase 6 — Cross-Phase SOC & Executive Dashboard + Automated Multi-Format Reporting  
**Location:** `D:\Sentinel_AI_Project\phase-6`  
**Live Endpoints:** `http://127.0.0.1:8080` (`sentinel-dashboard` container) & Kibana `Sentinel-AI Unified Executive Dashboard (Phases 1-5)`

---

## 1. What Phase 6 Delivers

1. **Multi-Phase Live Telemetry Aggregator (`src\aggregator.py`):**
   - Queries live Elasticsearch over verified HTTPS (`elasticsearch-ca.pem` + `ELASTIC_PASSWORD` from `phase-1\Sentinel AI\.env`).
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
   - Routes: `/`, `/health`, `/api/snapshot`, `POST /api/report/generate`, `/report/pdf`, `/report/html`, `/report/md`, `/report/chart.png`.

4. **Consolidated Kibana Executive Dashboard (`src\provision_kibana_dashboard.py`):**
   - Provisions **`Sentinel-AI Unified Executive Dashboard (Phases 1-5)`** (`sentinel-ai-unified-executive-v1`) with 6 Lens panels across Phases 1, 3, 4, and 5 (`http://localhost:5601/app/dashboards#/view/sentinel-ai-unified-executive-v1`).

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
- **Kibana Unified Dashboard:** `http://localhost:5601/app/dashboards#/view/sentinel-ai-unified-executive-v1`
