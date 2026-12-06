# Sentinel-AI CNI Prototype — Risk Management Strategy & Vulnerability Plan
**Covers:** `GV.RM-01`, `ID.RA-01`, `ID.RA-03` | **Version:** `1.0 (Academic CNI Prototype)` | **Review Date:** `2026-12-03`

## 1. Risk Appetite & Scoring Thresholds (`GV.RM-01`)
- **Network Intrusion (Phase 3):** Hybrid binary threshold `0.020119` calibrated for `<= 5%` FPR on CICIDS dev data; severity bands: `low` (`<0.75`), `medium` (`0.75–<0.90`), `high` (`>=0.90`).
- **Insider UEBA (Phase 4):** Composite score (`0–100`): `none` (`<40`), `low` (`40–<65`), `medium` (`65–<85`), `high` (`>=85`); alert fires at `>=57.5` (`V3`) or `>=62.5` (`SPEDIA`).
- **Escalation SLA Targets (Prototype Target):** Critical/High alerts triaged within `15 min`; Medium within `4 hr`; Low reviewed in daily digest.

## 2. Periodic Risk Assessment Sign-Off (`ID.RA-01`)
- Phase 7 (`FINAL_FYP_EVALUATION_AND_DEFENSE_REPORT.md`) documents key residual risks: (a) Phase 2 generalization limits on unseen attack days/families, (b) live `cicflowmeter` unit mismatch mitigated via explicit unit-normalization flag, (c) auth-only DB/file imputation when enterprise DB logs are disconnected, and (d) lack of MFA on local single-node Elastic/Kibana prototype (`PR.AA-03`).

## 3. Vulnerability & Integrity Scanning (`ID.RA-03`) — *Partially Compliant*
- **Implemented:** Automated SHA-256 verification of Phase 2/4 model bundles, `.gitignore` secret hygiene, zip leak audits, and HTTP `401` unauthenticated rejection checks in `verify_all_phases.ps1`.
- **Remaining Gap:** Scheduled network/container CVE scanner (`Trivy` / `OpenVAS`) is not yet automated on host/Docker images.
