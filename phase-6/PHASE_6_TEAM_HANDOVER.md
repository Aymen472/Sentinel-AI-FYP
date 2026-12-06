# Sentinel-AI Phase 6 (Unified Dashboard & Executive Reporting) — Handover Guide

**Module:** Phase 6 — Cross-Phase SOC & Executive Dashboard + Automated Multi-Format Reporting  
**Location:** `D:\Sentinel_AI_Project\phase-6`  
**Live Endpoints:** `http://127.0.0.1:8080` (`sentinel-dashboard` container) & Kibana `Sentinel-AI Unified Executive Dashboard (Phases 1-5)`

---

## 1. What Phase 6 Delivers

1. **Multi-Phase Live Telemetry Aggregator (`src\aggregator.py`):**
   - Queries live Elasticsearch over verified HTTPS (`elasticsearch-ca.pem`) as the **read-only** `sentinel_dashboard_reader` account (its write attempts get `HTTP 403`). The container receives **only** `SENTINEL_DASHBOARD_ES_*`, via the git-ignored `phase-6\.env.dashboard` written by `scripts\make_service_env.py`. The full phase-1 `.env` is not mounted; the only phase-1 file in the container is the public CA `.pem`, and `ELASTIC_PASSWORD` is absent (presence-checked 2026-12-06). `generate_executive_report.py --push-es` uses `sentinel_report_writer` (write only `sentinel-executive-reports*`); `provision_kibana_dashboard.py` uses `elastic` (Kibana admin). Missing variables fall back to `elastic`.
   - **Non-blocking refresh:** refreshes run one at a time in a background thread (`src\snapshot_refresher.py`), and requests that arrive during a refresh share one follow-up run. `/health` only reads the cached snapshot and reports `refreshing`. `?refresh=1` waits up to 75 s (`SNAPSHOT_REFRESH_WAIT_SECONDS`) and otherwise returns the cached snapshot with `refreshing: true`. Docker healthcheck: timeout 10 s, retries 5, start period 30 s.
   - Measured (2026-12-06, `phase-7\reports\latency_20261206T155029Z.json`):
     - Live refresh: median `5,890 ms` / p95 `7,814 ms`, `20/20` finished within the wait budget.
     - Cached snapshot: median `25.6 ms`.
     - `/health` during the 20 back-to-back refreshes: `217/217` returned `200`, median `19.2 ms`, p95 `60.5 ms`.
     - Before this change (`latency_20261206T144504Z.json`): live refresh `7,008` / `13,086 ms`, and the container could miss its 5 s healthcheck.
   - Unit tests for `compute_posture`, `posture_sensitivity`, `_triage_justified` / `save_triage_entry` live in `tests\test_posture_and_triage.py`; analyst tokens, single-flight refresh and env files in `test_analyst_auth.py`, `test_snapshot_refresher.py` and `test_service_env.py` (run with the suite: `Ran 57 tests … OK`).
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
   - **Verified 2026-12-06 (after L5 MFA):** Security Posture `72.0/100`, Grade `C`, risk `MODERATE` (raw `72.0`, no penalties: `0` Non-compliant controls); Operational Health `100.0`. Pillars: Platform `100.0`, Network `73.1`, Insider `37.0`, Compliance `81.6`.
     - The risk label is **borderline**: `HIGH` applies below `72` when high-severity insider alerts are open, and the score is exactly `72.0`. No rule was changed.
     - ±20% sensitivity range `69.3`–`74.8`: the grade stays `C`, but the risk label can be either `HIGH` or `MODERATE`.
     - The penalty and recommendation texts now name whichever controls are actually `Non-compliant` (previously `PR.AA-03` was hard-coded).
     - *History:* `66.2`, Grade `C`, risk `HIGH` (raw `71.2` − `5.0` MFA penalty, `PR.AA-03`) before L5; `65.4` while `A.8.20` was Partially compliant, before the Beats/Kibana TLS fix.
   - **Access (L5):** the dashboard is published on `127.0.0.1:8080` only. Remote access is via `https://soc.sentinel.lab`: Caddy + Authelia, password + TOTP (`mfa\README.md`). Local software on the host can still use `127.0.0.1:8080` (break-glass). **Triage writes need a per-analyst token** (`X-Sentinel-Token`, see section 2), and the analyst name comes from the token. A closure also needs a justification of at least 10 characters (`HTTP 400` otherwise). Every attempt (`200`/`400`/`401`/`503`) is logged to `alert_triage_audit.jsonl` with analyst, client IP and result. With no analysts configured, writes are refused (`503`, fail-closed). The client IP seen inside Docker is the gateway address, not the browser's. unknown pillars are excluded when ES is unreachable and `score_completeness_pct` is shown.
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

# 4) Per-service env file (run before 3, and again after rotating a service password; prints names only):
cd "D:\Sentinel_AI_Project"
.\phase-6\.venv-phase6\Scripts\python.exe scripts\make_service_env.py

# 5) Analyst triage token (printed ONCE; only a salted PBKDF2 hash is stored in phase-6\config\analysts.json):
.\phase-6\.venv-phase6\Scripts\python.exe scripts\create_analyst_token.py --name "Your Name"
.\phase-6\.venv-phase6\Scripts\python.exe scripts\create_analyst_token.py --list
.\phase-6\.venv-phase6\Scripts\python.exe scripts\create_analyst_token.py --revoke <token_id>
```

The dashboard asks for the token on the first triage click and keeps it in the tab's `sessionStorage` only. New or revoked tokens take effect without a restart.

Open in browser:
- **Unified Dashboard:** `http://127.0.0.1:8080`
- **Executive PDF:** `http://127.0.0.1:8080/report/pdf`
- **Kibana Unified Dashboard:** `https://localhost:5601/app/dashboards#/view/sentinel-ai-unified-executive-v1`
