# Sentinel-AI Roadmap v3: Refined Plan (2026-12-06)

Live editable version: https://claude.ai/artifact/2tToibxqfwMPENz6j9wDwB

Compares "Sentinel AI Road Map 2" with what is actually built in D:\Sentinel_AI_Project. All numbers come from project report files.

## 1. Roadmap vs what was actually built

| Roadmap 2 says | What the project actually has | Action for the roadmap |
|---|---|---|
| Phase 1: Security logs -> Filebeat -> Logstash -> ES -> AI -> Kibana | Winlogbeat 9.5.2 (Windows service) + Logstash auth.log file input -> ES 9.5.2 over TLS with auth enforced. No Filebeat. | Replace Filebeat with Winlogbeat and add the TLS/auth hardening as a Phase 1 deliverable. |
| Phase 1: sample auth, network and database logs | Auth and Windows logs are real. No database logs; Phase 4 imputes DB/file features to normal means on Windows hosts. | Drop "database logs" or mark it as a documented limitation. |
| Phase 2: CICIDS2017 + UNSW-NB15 + synthetic insider | Final hybrid is CICIDS2017 only. UNSW experiments exist (runs/unsw_hybrid_v1-v3) but are not in the final evaluation. Insider work moved to Phase 4 with real SPEDIA 2025 data. | List UNSW as an experiment and add SPEDIA. |
| Phase 2: "Compare ML, DNN, Hybrid" | Comparison exists in runs/cicids_hybrid_v4/reports/hybrid_results.json but was not shown in Phase 7. XGBoost alone scores better than the hybrid on the same test split (section 2). | Add the comparison table and explain it honestly. |
| Phase 3: Log -> Logstash -> ES -> AI engine | AI is a push service: Flow Receiver (8001) -> Inference API (8000) -> sentinel-ml-alerts. Validated on CICIDS-contract replay (10/10 benign, 10/10 attack). Live Wi-Fi path still has 35/79 feature differences. | Redraw the Phase 3 flow; say "real-time on CICIDS-contract flows", not "live network". |
| Phase 3: threat classification, confidence score | 15-class XGBoost family model; code labels confidence/risk as "uncalibrated prototype triage fields". | Write "uncalibrated score", not "confidence". |
| Phase 4: login time, DB access, downloads, IP, data access | Dual user+role baselines + Isolation Forest; SPEDIA F1 0.7606 / FPR 2.92%; V3 F1 0.9242; live Windows 4625/4672/4688/PowerShell signals. DB/download features imputed on live hosts. | Keep; add SPEDIA and dual baseline as named deliverables. |
| Phase 5: NIST CSF 2.0 + ISO 27001 -> score | 30 controls (19 NIST + 11 ISO), dual scores, Docker API on 8002. 81.6% assessed (2026-12-06, after L5 web MFA), NIST 81.2% / ISO 82.4%, 0 Non-compliant, 100% coverage (20/20 manual rows with SHA-256-verified evidence, self-attested), PR.AA-03 MFA Partially compliant (web access only). History: 78.9% / NIST 77.5% with PR.AA-03 Non-compliant before L5; a dip to 76.3% / ISO 73.5% earlier that day when the per-hop A.8.20 check found Beats/Kibana plaintext. | Done: evidence-backed manual controls and dual score. |
| Phase 6: dashboard + reports | Docker dashboard 8080, PDF/HTML/MD reports, Kibana dashboard, triage, dual posture score. | Matches; add triage and posture model. |
| Phase 7: metrics + RF/XGB/DNN/Hybrid comparison + timings | Automated 20-check harness (verify_all_phases.ps1); no model comparison, throughput or CIs (being added now). | Add these to Phase 7. |
| Not in roadmap | Docker microservices, TLS/secret hygiene, SHA-256 model integrity, live CNI Winlogbeat agent, Phase 2 release-gate/provenance audits | Add them; they are real strengths. |

## 2. Weaknesses of the roadmap itself

1. It doesn't match the build (Filebeat, UNSW, Phase 3 flow).
2. Phase 7 targets (accuracy >= 92%, FPR < 5%) have no scope: met only on the CICIDS dev split (99.26% / 4.40%); unseen-day Friday (0% / 2.14% recall) and CICDDoS2019 Portmap (0.0113% recall) fail.
3. Model comparison not reported. Same test split, validation-chosen thresholds (hybrid_results.json):

| Model | Accuracy | Attack recall | FPR |
|---|---:|---:|---:|
| Random Forest | 99.23% | 100% | 4.60% |
| XGBoost | 99.78% | 100% | 1.30% |
| DNN | 99.22% | 99.99% | 4.60% |
| Hybrid (0.1 / 0.1 / 0.8) | 99.26% | 100% | 4.40% |

   The hybrid was chosen by a recall-first rule on validation, where XGBoost missed ~1 attack row (validation recall 0.99993). Models are frozen; the fix is honest documentation, not retraining.
4. "CNI" in the title but no CNI/OT content (no ICS/SCADA data, Modbus/DNP3, ATT&CK for ICS).
5. No platform-security deliverable (plaintext Beats on 5044, HTTP Kibana, unauthenticated triage API, `elastic` superuser everywhere). *Update 2026-12-06: Beats 5044 and Kibana 5601 now use CA-verified TLS; A.8.20 is Compliant on live probes. Least-privilege ES service accounts are live (403 test passes). Later the same day: triage writes need per-analyst hashed tokens (L1), and the Phase 5/6 containers no longer see the full `.env` (L3). Later still: web MFA (Authelia TOTP + Caddy, L5) in front of the dashboard and Kibana; `PR.AA-03` Partially compliant (ES API, Windows logon, the Phase 5 API and local loopback access are not covered).*
6. No non-functional requirements (throughput, latency ~444 ms/flow API median, scale). *Update 2026-12-06: latency measured with `phase-7/src/measure_latency.py` (flow → ES indexed median 586.3 ms, p95 741.8 ms, n=20); after L2: median 502.4 ms, p95 835.1 ms, and `/health` 217/217 OK during 20 back-to-back dashboard refreshes (`latency_20261206T155029Z.json`); throughput and scale still not measured.*
7. No per-phase acceptance criteria, timeline, owners, risk register, testing/CI plan. *Update 2026-12-06: 70 unit tests (38 + 19 for L1–L3 + 7 exporter parity + 6 MFA) + GitHub Actions workflow added.*
8. RESPOND stops at "Alert" (no playbook).
9. No explainability/calibration items.

## 3. Refined roadmap (v3) with "done when"

- Phase 1 Secure ELK: done when ES HTTPS/401 pass, Winlogbeat service live, Beats and Kibana traffic TLS.
- Phase 2 Network AI: done when comparison table reported, hybrid-vs-XGBoost choice explained, generalisation limits stated.
- Phase 3 Real-time detection: done when 20-flow replay 10/10 + 10/10, p50/p95 latency and throughput reported, live exporter gap kept as WARN.
- Phase 4 Insider UEBA: done when dry run gives 30 scored / 14 alerts and SPEDIA metrics have 95% CIs.
- Phase 5 Compliance: done when manual rows link to hashed evidence, A.8.20 probe tests live listeners, MFA status changes only on automated evidence (done: `PR.AA-03` Partially compliant after the L5 web-MFA test).
- Phase 6 SOC dashboard: done when posture excludes unavailable sources, constants justified with sensitivity table, triage authenticated/audited, ATT&CK tags on alerts.
- Phase 7 Evaluation: done when harness waits for readiness, keeps run history, checks pinned hashes, shows model comparison and CIs, FAIL=0 on warm stack.
- Phase 8 (new) Hardening, docs, viva: least-privilege roles, ILM/snapshots, tests/CI, final report refresh, demo script, viva Q&A.

## 4. Next plan (in order)

| # | Task | Risk to live system |
|---|---|---|
| 1 | Phase 7 readiness gate + run history + pinned hashes | None |
| 2 | Model comparison in Phase 7 + final report | None |
| 3 | Bootstrap 95% CIs + base-rate analysis (read-only re-scoring) | None |
| 4 | TLS on Beats/Kibana, fix A.8.20 probe, healthcheck with --cacert — **Done 2026-12-06** | Medium (ELK/Winlogbeat restart) |
| 5 | Least-privilege ES users, no .env in containers, authenticated audited triage — **Done 2026-12-06:** service accounts live; per-service env files with `ELASTIC_PASSWORD` absent in containers (L3, residual: `http.p12` mounted ro in compliance); per-analyst token triage, fail-closed, every attempt audited (L1) | Medium |
| 6 | Evidence-backed manual compliance | Low |
| 7 | Posture model fix + sensitivity table | Low |
| 8 | MITRE ATT&CK tags + coverage panel | None |
| 9 | Inference latency + throughput test — **Latency done 2026-12-06** (throughput not yet) | Low |
| 10 | pytest + GitHub Actions CI — **Done 2026-12-06** (70 tests; CI not yet run on GitHub) | None |
| 11 | ILM, replicas-0 template, SLM snapshots, remove rubydebug — **Snapshots done 2026-12-06** (manual script, not SLM). **Off-host copy done (L4):** `scripts/es_snapshot_offhost.ps1` → OneDrive (C:/D: are one NVMe disk), 3117/3117 files SHA-256 verified, 0 mismatches (`phase-7/reports/offhost_backup_20261206T161517Z.json`); daily schtasks command documented, not created. ILM / replicas-0 / rubydebug still open | Low |
| 11a | Non-blocking dashboard refresh + tolerant healthcheck (L2) — **Done 2026-12-06** (`/health` 217/217 OK during 20 refreshes; verify 18/2/0 straight after) | Low |
| 12 | Refresh README / final report / roadmap with final numbers — **Done 2026-12-06** | None |
| 13 | Thesis chapters, demo script, viva Q&A | None |
| 14 | MFA (TOTP) for Kibana + dashboard via Authelia + Caddy reverse proxy, TLS kept — **Done 2026-12-06 (L5):** Kibana and the dashboard bound to 127.0.0.1; automated test 14/14 PASS; `PR.AA-03` Partially compliant; posture 66.2 → 72.0 (Grade C, risk MODERATE at the 72 boundary, borderline). Caveat: local software can bypass via loopback (break-glass) | Medium |
| 15 | Phase 2/3 generalisation, additive only: exporter-parity adapter for live CICFlowMeter; separately trained "v5 candidate" with leave-one-day-out, reported next to frozen v4 — **Done 2026-12-06 (L6), research only:** parity study shows algorithmic differences (62/79 features still differ after a scale/unit adapter), so the adapter stays off; the v5 LODO candidate has lower FPR but low unseen-family recall (Tue 0.07%, Wed 49.9%, Thu 51.7%, Fri 29.6%, Portmap 15.6%), so it is not better than v4 and is not deployed | Low (frozen models untouched) |

Not planned: retraining/replacing frozen Phase 2/4 models; claiming the live Wi-Fi path works.
