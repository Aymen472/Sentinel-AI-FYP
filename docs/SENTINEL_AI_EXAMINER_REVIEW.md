# Sentinel-AI: Examiner Review and Distinction Roadmap (2026-12-06)

Live editable version: https://claude.ai/artifact/J212kPEn9GywxqTVChnSh1
Read-only review; all numbers from project report files (base-rate figures are derived arithmetic).

## 1. Headline

> **Update 2026-12-06 17:15 UTC (after L5 web MFA and the L6 research studies):** verify_all_phases is VERIFIED (FYP READY), 18 PASS / 2 WARN / 0 FAIL (history `phase7_e2e_20261206T171528Z_VERIFIED.json`); Phase 4 dry run 30/14; 70 unit tests OK; 147/147 `sentinel-*` indices green.
> - **Compliance:** 81.6% (NIST 81.2%, ISO 82.4%); 0 Non-compliant.
> - **PR.AA-03 (MFA):** Partially compliant. Password + TOTP (Authelia behind Caddy on 443) guards web access to the dashboard and Kibana; the automated test passed 14/14. Not covered: the ES API 9200, Windows logon, the Phase 5 API 8002, and local loopback access, which is the deliberate break-glass path.
> - **Security Posture:** 72.0, Grade C, risk MODERATE. The label is borderline: the score sits exactly on the 72 HIGH/MODERATE boundary, and the ±20% sensitivity range is 69.3–74.8. No rule was changed.
> - **L6 research (not deployed):**
>   - Exporter parity: the differences are algorithmic. 62/79 features still differ after a scale/unit adapter, so the adapter stays off.
>   - v5 leave-one-day-out candidate: lower FPR, but low unseen-family recall (Tue 0.07%, Wed 49.9%, Thu 51.7%, Fri 29.6%, Portmap 15.6%). It is not better than v4, and v4 stays frozen with its documented figures unchanged.
> - Earlier numbers below (78.9% / 66.2 / HIGH) are kept as dated history.

> **Update 2026-12-06 15:20 UTC (hardening & engineering evidence):** least-privilege Elasticsearch service accounts are live for Logstash, Phase 3, Phase 4, Phase 5 and the Phase 6 dashboard/report (`scripts/test_least_privilege.py` PASS for all 6; read-only dashboard write gets HTTP 403); measured latency (flow → ES indexed median 586.3 ms, p95 741.8 ms, n=20; API inference median 510.9 ms); 38 offline unit tests pass locally with a GitHub Actions workflow (not yet run on GitHub); first Elasticsearch snapshot SUCCESS (147 indices, 147/147 shards) with a matching renamed-index restore test; 147/147 sentinel-* indices green; ES healthcheck now uses --cacert (applies on next ES recreate). verify_all_phases: 18 PASS / 2 WARN / 0 FAIL, dry run 30/14 (`phase7_e2e_20261206T152002Z_VERIFIED.json`). Compliance and posture unchanged (78.9%; 66.2, Grade C). Still open: containers mount phase-1 incl. .env, unauthenticated triage API, snapshots not yet off-host.
>
> **Update 2026-12-06 14:31 UTC (after TLS on Beats 5044 and Kibana 5601):** verify_all_phases is VERIFIED (FYP READY), 18 PASS / 2 WARN / 0 FAIL (history `phase7_e2e_20261206T143020Z_VERIFIED.json`); Phase 4 dry run 30 scored / 14 alerts. A.8.20 is now Compliant: all 4 ELK hops are TLS-encrypted, and Beats and Kibana are confirmed by live CA-verified TLS connections, not a string match. Compliance 78.9% (NIST 77.5%, ISO 82.4%; 17 Compliant / 11 Partial / 1 Non-compliant PR.AA-03 MFA / 1 N/A). Security Posture 66.2, Grade C, risk HIGH (raw 71.2 - 5.0 MFA penalty); Operational Health 100; ±20% sensitivity 63.4–68.9, grade not stable (C/D). README.md and FINAL_FYP_EVALUATION_AND_DEFENSE_REPORT.md now quote this run.
>
> **Update 2026-12-06 13:51 UTC (after improvements):** verify_all_phases is VERIFIED (FYP READY), 18 PASS / 2 WARN / 0 FAIL, frozen-model hashes 7/7. Compliance 76.3% (NIST 77.5%, ISO 73.5%; A.8.20 now honestly Partially compliant). Security Posture 65.4, Grade C (raw 70.4 - 5.0 MFA penalty); Operational Health 100. FINAL_FYP_EVALUATION_AND_DEFENSE_REPORT.md and README.md quoted this run until the TLS update below. The bullets below are the original review snapshot from earlier the same day and are kept as written.

- Latest phase7_e2e_evaluation.json (2026-12-06 10:39 UTC): ATTENTION REQUIRED, 8 PASS / 2 WARN / 10 FAIL, because ES and Kibana were still "health: starting" (no readiness wait in the harness).
- executive_summary.json regenerated in the same window: overall 18.7, Grade F, telemetry 0. The 18 PASS / Grade C (66.2) state survives only as the embedded 2026-12-03 16:52 UTC run.
- Stale docs: FINAL_FYP_EVALUATION_AND_DEFENSE_REPORT.md quotes the older 17 PASS run and old Phase 5 numbers (88.5 / 39.7 / 33.3); README says "Phases 1 through 5" and step 3 defines $Py3 but runs & $Py.

## 2. Strengths
- Real end-to-end integration across 7 phases (Winlogbeat -> Logstash -> ES 9.5.2 TLS -> ML/UEBA -> compliance -> dashboard -> verification).
- Honest Phase 2 evaluation: grouped splits, validation-only thresholds, published failures (Friday 0% / 2.14%, CICDDoS2019 0.0113%, CSE-CIC-2018), release-gate/provenance audits.
- Phase 4 methodology: chronological SPEDIA split, normal-only training, validation tuning, ablation (rules F1 0.6286 / FPR 17.77% vs hybrid F1 0.7606 / FPR 2.92%), explainable dual baselines.
- Phase 5 dual scores with MFA honestly Non-compliant and a non-certification disclaimer.
- Security hygiene: ES HTTPS + CA verification, 401, .gitignore for secrets, zip secret scan, Phase 4 SHA-256 manifest.
- Pinned Python 3.9.13 stack, lockfiles, one-command verification.

## 3. Weaknesses an examiner may find
Phase 7: no readiness gate; Phase 2 "SHA-256 check" only hashes (no expected values); metrics re-read not re-measured; each run overwrites the last.
Phase 2: threshold 0.0201 on a 3,000-benign / 14,939-attack test set; at 1% prevalence precision ~18.7%, at 0.1% ~2.2% (derived); DNN weight 0.8 needs justification; XGBoost alone has lower FPR (1.30% vs 4.40%).
Phase 3: ~444 ms median per flow (per-row keras predict); no auth on 8000/8001; live Wi-Fi 35/79 mismatch (documented).
Phase 4: no confidence intervals (77 malicious test windows); Track B 100% recall is circular (synthetic data generated by the team).
Phase 5: A.8.20 TLS marked Compliant via a string match although Beats 5044 is plaintext and Kibana is HTTP; manual CSV overrides automated probes; 100% coverage rests on 20 self-attested rows with unchecked evidence_ref.
Phase 6: arbitrary posture constants with no sensitivity analysis; posture collapses when services are down; fewer detections / triaging alerts raises the score via an unauthenticated POST /api/alerts/triage on 0.0.0.0:8080; containers mount the whole phase-1 folder (.env, certs) and use the `elastic` superuser.
Phase 1: ES healthcheck uses curl -k; no ILM/templates/snapshots; Logstash rubydebug on every event.
Engineering: no tests/CI for Phases 3-6; stale docs.

## 4. Likely viva questions
1. Phase 7 JSON says 10 FAIL and dashboard says Grade F today: which is real?
2. What does the Phase 2 SHA-256 check compare against?
3. False alerts per day at 4.40% FPR and realistic prevalence? Why threshold 0.02?
4. Why DNN weight 0.8? Why the hybrid if XGBoost alone is better?
5. Detector or memoriser of CICIDS2017, given Friday/CICDDoS2019 results?
6. Is Winlogbeat -> Logstash encrypted? Is Kibana?
7. Who signed off the 20 manual controls; where is the evidence?
8. Justify each posture constant; sensitivity to +/-20%?
9. Can anyone mark all alerts false positive to raise the score?
10. CI on SPEDIA F1 0.7606 with 77 positives?
11. Isn't Track B 100% recall circular?
12. Scale beyond one node/host; ingest rate?
13. MITRE ATT&CK / ICS mapping?

## 5. Ranked improvements (none touch frozen models)
Tier 1: (1) Phase 7 readiness gate, run history, pinned hashes; (2) TLS on Beats/Kibana + fix A.8.20 probe + healthcheck --cacert; (3) least privilege + authenticated audited triage; (4) refresh README/final report (last).
Tier 2: (5) bootstrap CIs + base-rate/threshold analysis via read-only re-scoring; (6) evidence-backed manual compliance; (7) justified, separable posture model; (8) MITRE ATT&CK tagging.
Tier 3: (9) inference latency; (10) pytest + CI; (11) ILM, snapshots, remove rubydebug.
Suggested order: 1 -> 2 -> 3 -> 5 -> 6 -> 7 -> 8 -> 9/10/11 -> 4. Items 2 and 3 need a careful live restart and the user's go-ahead.
