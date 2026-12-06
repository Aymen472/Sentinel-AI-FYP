# Sentinel-AI review documents (2026-12-06)

Live, editable versions (Claude Docs):

- Examiner Review and Distinction Roadmap: https://claude.ai/artifact/J212kPEn9GywxqTVChnSh1
- Roadmap v3 (Refined Plan, compared with "Sentinel AI Road Map 2"): https://claude.ai/artifact/2tToibxqfwMPENz6j9wDwB

Markdown snapshots of both are saved next to this file:
- SENTINEL_AI_EXAMINER_REVIEW.md
- SENTINEL_AI_ROADMAP_V3.md

Improvements being implemented now (items 1-3, no live-stack restart):
1. Phase 7 readiness gate + append-only run history + pinned model SHA-256 (phase-7/config/expected_hashes.json)
2. RF / XGBoost / DNN / Hybrid comparison table in the Phase 7 HTML/PDF report
3. Read-only bootstrap 95% CIs + base-rate analysis:
   - phase-2/sentinel-ai-ml/operating_point_analysis.py -> runs/operating_point_analysis_v1/operating_point_analysis.json
   - phase-4/src/bootstrap_ci.py -> phase-4/reports/bootstrap_ci.json
