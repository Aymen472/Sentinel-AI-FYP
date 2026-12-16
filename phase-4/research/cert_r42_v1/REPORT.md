# CERT r4.2 insider-threat evaluation (research, separate from the frozen Phase 4 model)

Date: 2026-12-12. Protocol: `protocol.json`, frozen before any CERT data was on disk
(SHA-256 `bd291102…cb03414`, re-checked by `evaluate.py`). Raw numbers: `results.json`, `build_summary.json`.
Frozen Phase 4 bundle: SHA-256 identical before and after; nothing in `phase-4/models/` was written.

## Data
- Official CMU SEI / KiltHub "Insider Threat Test Dataset" r4.2 (CC BY 4.0). `r4.2.tar.bz2` (4.82 GB) and
  `answers.tar.bz2` matched CMU's published SHA-256 checksums. Extracted with a path-checked extractor.
- 330,285 user-days, 1,000 users, 2010-01-02 → 2011-05-17. 986 malicious user-days from 70 insiders
  (scenario 1: 30, scenario 2: 30, scenario 3: 10). Base rate in test: 246 / 83,982 = **0.29%**.

| Split (fixed dates) | User-days | Malicious days | Insiders active |
|---|---|---|---|
| train (< 2010-09-01) | 169,000 | 352 | 27 |
| validation (2010-09-01 → 2010-12-31) | 77,303 | 388 | 40 |
| test (≥ 2011-01-01) | 83,982 | 246 | 19 (sc1 7, sc2 10, sc3 **1**) |

## Results on the test period (once, thresholds fixed on validation)

| Model | ROC AUC [95% CI] | PR AUC | Precision | Recall | F1 | FPR | Alerts / day / 1,000 users |
|---|---|---|---|---|---|---|---|
| A(i) frozen Phase 4 bundle (transfer, own threshold) | **0.400** [0.315, 0.503] | 0.0023 | 0.19% | 3.25% | 0.0036 | 5.04% | 34.7 |
| A(ii) research IsolationForest (contract + CERT-native + baselines) | **0.819** [0.794, 0.844] | 0.0075 | 0.38% | 1.22% | 0.0058 | 0.93% | 6.45 |
| Ablation: contract features + baselines only | 0.709 [0.655, 0.768] | 0.0047 | 0.29% | 0.81% | 0.0043 | 0.81% | 5.58 |

95% CIs are per-USER block bootstrap (2,000 resamples). Point CIs for precision/recall/F1 all include ~0.

Per-scenario detection in test (insider counted as detected if ≥1 malicious day alerted):

| Model | Scenario 1 (7) | Scenario 2 (10) | Scenario 3 (1) |
|---|---|---|---|
| A(i) frozen | 3 | 0 | 1 |
| A(ii) candidate | 2 (median 0.5 days to first alert) | 0 | 1 |
| Ablation | 0 | 1 (48 days) | 1 |

Validation (for context, not used for claims): A(ii) detected 10/15, 2/19 and 4/4 insiders by scenario at 1% FPR.

## Honest reading
1. **The frozen Phase 4 model does not transfer to CERT.** AUC 0.40 is worse than chance and its own threshold
   fires on 5% of normal user-days. This was expected: it was trained on synthetic V3 users in different units.
   Every CERT user is unseen, and the strongest CERT signals (USB, web uploads, job sites) are not in its 10-feature contract.
   This does not contradict its documented V3 / SPEDIA results. It shows those results do not generalise to a different
   organisation's data without re-baselining.
2. **A ranking signal exists when the features fit the data.** The research candidate reaches AUC 0.82
   [0.79, 0.84]. The CERT-native features (USB, file copies, external e-mail, web categories) add about +0.11 AUC over the
   contract-only ablation (0.71).
3. **It is still not a usable day-level detector.** At the pre-registered 1% FPR, user-day recall is 1.2% and
   precision 0.38%. The base rate is 0.29%, so about 1 alert in 260 is a true insider day, and the per-user
   CIs include zero. Scenario 2 (slow data theft over weeks) is essentially missed by all models.
4. Scenario 3 has a single insider in the test period (fixed split, as pre-registered), so "1/1" is anecdotal.
5. Imputed / approximated features (failed logins, DB queries, unique IPs, data volume) are listed in the protocol.

## What this means for the viva
- Honest negative result for transfer: the Phase 4 model is environment-specific and needs per-organisation baselining.
- Unsupervised user-day anomaly detection on CERT ranks insiders above chance (AUC 0.82). At realistic alert budgets it does
  not catch slow exfiltration, which matches the literature's view that sequence/user-level aggregation (multi-day
  windows) is needed. Possible next step: weekly user aggregates and a sequence model. Not done here.
- CERT r4.2 is synthetic, so none of these numbers is claimed to transfer to a real organisation.
