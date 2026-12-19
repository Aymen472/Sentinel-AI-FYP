# Sentinel-AI CNI Prototype — Risk Management Strategy & Vulnerability Plan
**Covers:** `GV.RM-01`, `ID.RA-05`, `ID.RA-01` (IDs aligned to the official NIST CSF 2.0 text on 2026-12-14) | **Version:** `1.0 (Academic CNI Prototype)` | **Review Date:** `2026-12-03`

## 1. Risk Appetite & Scoring Thresholds (`GV.RM-01`)
- **Network Intrusion (Phase 3):** Hybrid binary threshold `0.020119` calibrated for `<= 5%` FPR on CICIDS dev data; severity bands: `low` (`<0.75`), `medium` (`0.75–<0.90`), `high` (`>=0.90`).
- **Insider UEBA (Phase 4):** Composite score (`0–100`): `none` (`<40`), `low` (`40–<65`), `medium` (`65–<85`), `high` (`>=85`); alert fires at `>=57.5` (`V3`) or `>=62.5` (`SPEDIA`).
- **Escalation SLA Targets (Prototype Target):** Critical/High alerts triaged within `15 min`; Medium within `4 hr`; Low reviewed in daily digest.

## 2. Risk Assessment from Threats, Vulnerabilities, Likelihood & Impact (`ID.RA-05`)
- **Likelihood x impact:** the Phase 6 assessment report (`phase-6/src/assessment_data.py`, `METHODOLOGY`) scores every risk on a 5x5 matrix (score = L x I; Critical 15-25, High 10-14, Medium 5-9, Low 1-4) and orders the action plan by that score (deadlines 7/14/30/90 days).
- Phase 7 (`FINAL_FYP_EVALUATION_AND_DEFENSE_REPORT.md`) documents key residual risks: (a) Phase 2 generalization limits on unseen attack days/families, (b) live `cicflowmeter` unit mismatch mitigated via explicit unit-normalization flag, (c) auth-only DB/file imputation when enterprise DB logs are disconnected, and (d) lack of MFA on local single-node Elastic/Kibana prototype (`PR.AA-03`).

## 3. Vulnerabilities Identified, Validated & Recorded (`ID.RA-01`) — *Partially Compliant*
- **Implemented:** Automated SHA-256 verification of Phase 2/4 model bundles, `.gitignore` secret hygiene, zip leak audits, and HTTP `401` unauthenticated rejection checks in `verify_all_phases.ps1`.
- **First CVE scan (2026-12-19):** `scripts/vuln_scan.py` (Trivy 0.77.0) scanned all 7 running container images and 12 Python dependency files. Result: 69 critical and 1,120 high findings, counted once per image. Evidence: `docs/evidence/vulnerability_scan.json` (kept on the lab PC, not in the public repository).
- **What this means:** a finding is a known CVE in an installed package, not proof that it can be exploited here. Most of the critical findings (45 of 69) are in the two project-built images, which still use the old `python:3.9.13-slim` base.
- **Remaining gap:** (1) update the base images and the Authelia and Caddy versions, then rescan; (2) validate the critical findings that remain; (3) schedule the scan; (4) cover Windows itself.
