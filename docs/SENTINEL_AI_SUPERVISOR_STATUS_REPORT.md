# Sentinel-AI: Project Status and Phase 2 Generalisation Report

Prepared by Aymen Abbas · 6 December 2026

## Summary

All seven phases of Sentinel-AI are built, integrated and verified; the only open technical gap is how well the Phase 2 network-intrusion model generalises to attacks and networks it has not seen. The end-to-end verification harness reports 18 PASS, 2 WARN, 0 FAIL on 6 December 2026.

On seen data (the CICIDS2017 development test split) the frozen hybrid model meets the project targets: 99.26% accuracy and a 4.40% false positive rate (target: accuracy at least 92%, FPR below 5%). On unseen data (a held-out day and a different dataset) recall falls to near zero. Several additive research studies have measured this gap and found partial improvements, but none reaches the targets on unseen data.

This report asks for guidance on one question: how much further Phase 2 generalisation work is in scope for the FYP, and which of the improvement options in this report to pursue.

## Overall project status

Every phase is running on the live stack and passes its automated checks; numbers below are from the verification run and reports of 6 December 2026.

| Phase | Scope | Verified status |
| --- | --- | --- |
| 1. Data pipeline | ELK 9.5.2, Winlogbeat ingestion from the host | Running. TLS on all four hops (Elasticsearch, Logstash output, Beats 5044, Kibana). 147/147 indices green. Snapshots taken, restore-tested and copied off-host. |
| 2. Network ML detection | Hybrid RF + XGBoost + DNN on CICIDS2017 | Frozen v4 model. Seen-data targets met; unseen-data generalisation is the open gap (see below). |
| 3. Real-time inference | Inference API and flow receiver indexing to Elasticsearch | Running. Replay test 10/10 benign and 10/10 attack correct. Median inference latency 434 ms; flow-to-index 502 ms. WARN: live CICFlowMeter exports differ on 35 of 79 features. |
| 4. UEBA insider threat | Isolation Forest and dual-baseline models | Running. SPEDIA F1 0.761 (95% CI 0.676–0.833), V3 F1 0.924 (0.887–0.954). Batch dry run 30 scored, 14 alerts. |
| 5. Compliance engine | 30 NIST CSF 2.0 and ISO/IEC 27001:2022 controls | 81.6% overall (NIST 81.2%, ISO 82.4%), 0 non-compliant. 20/20 manual rows backed by hash-verified evidence. Self-assessed; no certification is claimed. |
| 6. SOC dashboard | Posture scoring, triage, MITRE ATT&CK view | Security posture 72.0, grade C (borderline: 69.3–74.8 under ±20% weight changes). Operational health 100. 14 ATT&CK techniques across 10 tactics tagged. |
| 7. Evaluation | End-to-end harness, tests, CI | 18 PASS, 2 WARN, 0 FAIL. 80 unit tests pass. Pinned SHA-256 hashes confirm the frozen models are unchanged. |

Security hardening added in the final stage: six least-privilege Elasticsearch service accounts, per-analyst triage tokens, and TOTP multi-factor authentication (Authelia) for web access to Kibana and the dashboard. MFA does not yet cover the Elasticsearch API or Windows logon, so the MFA control is rated partially compliant.

## Phase 2: models, data and evaluation protocol

The production model (v4) is a weighted soft-voting hybrid of three classifiers, chosen and frozen on validation data only.

- **Base models:** Random Forest, XGBoost and a deep neural network (DNN), all trained on the same split.
- **Hybrid:** weights RF 0.1, XGBoost 0.1, DNN 0.8; decision threshold 0.0201. Weights and threshold were selected on the validation set with a recall-first rule subject to FPR below 5%.
- **Development data:** a CICIDS2017 sample with 79 flow features. Identical feature vectors are grouped so that no duplicate crosses splits (seed 42): 83,721 training, 17,943 validation and 17,939 test rows. The sample contains 20,000 benign and 99,503 attack groups.
- **Unseen evaluation data:** the held-out CICIDS2017 Friday attack classes (Bot, PortScan, DDoS), and the Portmap attack from CICDDoS2019, a separate dataset captured on a different network.
- **Statistics:** 95% confidence intervals from 2,000 bootstrap resamples; a paired comparison of hybrid against XGBoost; precision at realistic attack prevalence (base-rate analysis).
- **Integrity:** the six v4 model files are pinned by SHA-256 and checked on every verification run. All later experiments were written to new folders and never modify v4.

## Phase 2 results on seen data

On the CICIDS2017 test split the hybrid meets both targets, with 99.26% accuracy and 4.40% FPR; XGBoost alone achieves a lower FPR.

| Model (test split, 17,939 rows) | Accuracy | Attack recall | False positive rate |
| --- | --- | --- | --- |
| Hybrid v4 (production) | 99.26% | 100.00% | 4.40% (95% CI 3.68–5.21) |
| XGBoost | 99.78% | 100.00% | 1.30% (95% CI 0.93–1.74) |
| Random Forest | 99.23% | 100.00% | 4.60% |
| DNN | 99.22% | 99.99% | 4.60% |

The hybrid's FPR is 3.1 percentage points higher than XGBoost's (95% CI 2.46–3.82), and higher in every bootstrap resample. This matters in deployment: if 1% of real traffic were malicious, only about 18.7% of hybrid alerts would be true attacks, against 43.7% for XGBoost. The hybrid was kept because it was selected by the pre-registered recall-first rule; the comparison is reported openly.

## Phase 2 results on unseen data and diagnosis

On data outside the development distribution, v4 detects almost nothing, so the unseen-data targets are not met.

| Unseen test | v4 result |
| --- | --- |
| CICIDS2017 Friday attack classes, held out | Recall 0% to 2.14% |
| CICDDoS2019 Portmap (different network) | Recall 0.0113% |
| Live CICFlowMeter export from the host | 35 of 79 features differ from the training extraction |

**Diagnosis.** The model is neither underfitted nor overfitted in the usual sense: training, validation and test scores are all above 99%, and validation FPR (4.3%) matches test FPR (4.4%). The failure is a generalisation problem under distribution shift, with three measured causes:

1. **Unseen attack families.** In a leave-one-day-out study, a model scoring 99.98% recall on its training days reached only 0.07% to 51.7% recall on attack families it had never seen.
2. **Dataset artefacts.** Features tied to the capture (ports, TCP window sizes, header lengths) let a model learn the dataset rather than the attack.
3. **Feature-extractor shift.** A parity study of 99,844 matched flows showed that the original and corrected CICFlowMeter versions differ algorithmically on 69 of 79 features; unit scaling cannot correct this.

## Research studies on unseen performance

Three additive studies were run on 6 December 2026; the most promising lever is training on more than one dataset, which raised Portmap recall from 15.6% to 86.5%, but no study meets the targets across all unseen tests. None of these models is deployed.

**Study A: leave-one-day-out candidate (v5).** Seven capture-specific features were removed, each day was normalised separately, and the threshold was set on training days only at FPR ≤ 1%. Each CICIDS2017 day was held out in turn.

| Held-out day | Unseen families | v5 recall | v5 FPR |
| --- | --- | --- | --- |
| Monday | none (benign only) | n/a | 3.84% |
| Tuesday | FTP/SSH-Patator | 0.07% | 0.60% |
| Wednesday | DoS variants, Heartbleed | 49.88% | 1.91% |
| Thursday | Web attacks, Infiltration | 51.69% | 13.12% |
| Friday | Bot, DDoS, PortScan | 29.64% | 16.89% |
| CICDDoS2019 Portmap | external dataset | 15.61% | 34.47% |

**Study B: benign-only anomaly layer with open-set alerts.** Four detectors (Isolation Forest, kNN, autoencoder, Mahalanobis) flag traffic unlike benign training traffic and route it as "unknown suspicious". With the pre-registered per-day normalisation, the layer added almost nothing (+0.3 points recall), because on attack-heavy days attacks become the normalisation centre. A follow-up normalised against benign training traffic helped on some days (Thursday recall 51.7% to 95.0% at 13.9% FPR; Tuesday 0.07% to 57.5% at 1.6% FPR), but it was not pre-registered and is treated as a hypothesis. It gave no useful result on Portmap.

**Study C: adding CSE-CIC-IDS2018.** A 2.0 GB subset of six 2018 days was mapped one-to-one onto the same features.

- Training on 2017 alone and testing on 2018 flags 47–60% of 2018 benign traffic, so it is not usable.
- Training on 2017 plus 2018 cut FPR sharply (Thursday 13.12% to 0.14%, Friday 16.89% to 0.67%) and raised Portmap to **86.53% recall at 9.01% FPR**, the best external result in the project.
- Recall became unstable by family: Thursday fell to 0.3%, Friday DDoS to 0.4%, Patator stayed at 0%.
- Data-quality finding: the 139,890 "SlowHTTPTest" rows in 2018 reduce to 55 distinct vectors, 55% identical to FTP-BruteForce rows.

Caveat for all cross-year numbers: 2017 uses the corrected CICFlowMeter and 2018 the original one, so network change and extractor change are mixed.

## Options for further improvement

Three work packages are proposed; all are free and additive (v4 stays frozen), and differ only in time, computing load and disk space.

| Option | Work | Time | Download | What it can show |
| --- | --- | --- | --- | --- |
| 1. Full programme (recommended) | Robust features, balanced multi-dataset training, pre-registered test on more CICDDoS2019 attacks, site adaptation | 5–7 hours | A few GB | The most complete and honest picture, including a deployment-realistic result |
| 2. Robust features and balanced training only | Train only on features stable across extractors (byte, packet and flag ratios); weight every day and dataset equally | 2–3 hours | None | Whether recall collapses such as Thursday and DDoS can be reduced; does not test new networks |
| 3. Confirmation test only | Test the existing 2017+2018 model, design fixed in advance, on CICDDoS2019 DNS, LDAP, NTP and SSDP attacks | 2–3 hours | A few GB | Whether the 86.5% Portmap result is real or specific to one capture; does not improve the model |

**Site adaptation** (part of Option 1) recalibrates the threshold and normaliser using 1–5% of the target network's own benign traffic. This is how intrusion detectors are deployed in practice and is likely the largest FPR gain, but it would be reported as an adapted result, not a fully unseen one.

**Additional datasets that could be added:**

- **Remaining CICDDoS2019 attacks:** same feature set, usable immediately.
- **UNSW-NB15:** new attack types, but a different feature set that needs mapping first.
- **ICS datasets such as SWaT, WADI or Modbus captures:** closest to critical national infrastructure, but they are sensor or industrial-protocol data rather than network flows, and some require an access request. This would be a new module rather than an extension of Phase 2.

**Realistic targets.** At 1% attack prevalence, 92% precision would need an FPR near 0.08%, which none of our unseen-data experiments approaches. A fairer unseen-data target is recall of at least 92% at FPR of at most 5%, with precision reported separately at stated prevalence.

## Scope considerations and guidance requested

The core FYP deliverables are complete and verified; the remaining Phase 2 work is research beyond the original scope, and guidance is requested on how much of it to include.

- **Already within scope and complete:** a working seven-phase platform, seen-data targets met, the unseen-data limitation measured with three studies and reported openly.
- **Low scope risk:** Option 2 or Option 3, which reuse existing data and methods and fit in one session.
- **Moderate scope risk:** Option 1, which adds a deployment-realistic site-adaptation result and more external testing.
- **Likely beyond scope:** adding ICS datasets (SWaT, WADI), which would introduce a new data modality and effectively a new module.

Guidance is requested on:

1. Whether meeting the targets on the development test split, with the unseen-data gap measured and documented, is sufficient for the FYP.
2. Which option, if any, to pursue before submission.
3. Whether the unseen-data target should be restated as recall and FPR, with precision reported at a stated prevalence.
4. Whether the hybrid should remain the production model, given that XGBoost alone has a lower FPR (1.30% against 4.40%).
5. Whether an ICS dataset is expected, given the critical-infrastructure framing, or can be listed as future work.

### Evidence location

All figures come from the project repository: `phase-2/sentinel-ai-ml/runs/cicids_hybrid_v4/reports/hybrid_results.json`, the research reports under `phase-2/sentinel-ai-ml/runs/` (`cicids_lodo_v5_candidate`, `anomaly_openset_v1`, `cse2018_crossyear_v1`), and the verification history in `phase-7/reports/history/`.
