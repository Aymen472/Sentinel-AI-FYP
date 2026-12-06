# CICIDS2017 <-> CSE-CIC-IDS2018 cross-year study v1 (research only)

Status: **RESEARCH ONLY - not deployed; v4, v5 and Phase 4 untouched**. Generated 2026-12-06T20:26:13.410771+00:00.

Caveat: 2017 = corrected CICFlowMeter (Engelen et al.); 2018 = original CICFlowMeter-V3 processed CSVs - cross-year numbers mix network and extractor shift. 2018 rows are a stratified sample (stratified random per day: <= 150000 benign, <= 60000 per attack label). 'Unseen' = family group absent from training. P@1% = precision if attacks were 1% of traffic. Fusion = supervised OR IsolationForest@1% benign-validation FPR.

## 2018 subset

| Day | File | Finite rows | Sampled rows | Attack labels (full-file counts) |
|---|---|---:|---:|---|
| cse_14-02 | Wednesday-14-02-2018_TrafficForML_CICFlowMeter.csv | 1,044,751 | 270,000 | FTP-BruteForce 193,354, SSH-Bruteforce 187,589 |
| cse_15-02 | Thursday-15-02-2018_TrafficForML_CICFlowMeter.csv | 1,040,548 | 202,498 | DoS attacks-GoldenEye 41,508, DoS attacks-Slowloris 10,990 |
| cse_16-02 | Friday-16-02-2018_TrafficForML_CICFlowMeter.csv | 1,048,574 | 270,000 | DoS attacks-Hulk 461,912, DoS attacks-SlowHTTPTest 139,890 |
| cse_21-02 | Wednesday-21-02-2018_TrafficForML_CICFlowMeter.csv | 1,048,575 | 211,730 | DDOS attack-HOIC 686,012, DDOS attack-LOIC-UDP 1,730 |
| cse_23-02 | Friday-23-02-2018_TrafficForML_CICFlowMeter.csv | 1,042,867 | 150,566 | Brute Force -Web 362, Brute Force -XSS 151, SQL Injection 53 |
| cse_02-03 | Friday-02-03-2018_TrafficForML_CICFlowMeter.csv | 1,044,525 | 210,000 | Bot 286,191 |

## A - train 2017 only (v5 all-days model) -> 2018 days

| Test set | Unseen family labels | Sup. recall | Sup. FPR | Sup. F1 | Sup. P@1% | +IF recall | +IF FPR | +IF F1 | +IF P@1% | Anomaly-only TP | +IF-ref recall | +IF-ref FPR | +IF-ref P@1% | IF-ref anomaly-only TP |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| cse_14-02 | - | 97.99% | 49.50% | 0.7542 | 1.96% | 97.99% | 49.50% | 0.7542 | 1.96% | 0 | 99.93% | 51.86% | 1.91% | 2327 |
| cse_15-02 | - | 87.29% | 59.07% | 0.4903 | 1.47% | 87.29% | 59.07% | 0.4903 | 1.47% | 0 | 87.30% | 59.25% | 1.47% | 2 |
| cse_16-02 | - | 50.89% | 4.12% | 0.6523 | 11.10% | 50.89% | 4.12% | 0.6523 | 11.10% | 0 | 50.89% | 4.12% | 11.10% | 1 |
| cse_21-02 | - | 78.47% | 99.55% | 0.3733 | 0.79% | 78.47% | 99.55% | 0.3733 | 0.79% | 0 | 78.47% | 99.96% | 0.79% | 0 |
| cse_23-02 | - | 94.35% | 47.32% | 0.0148 | 1.97% | 94.35% | 47.32% | 0.0148 | 1.97% | 0 | 98.06% | 56.53% | 1.72% | 21 |
| cse_02-03 | - | 99.93% | 47.70% | 0.6262 | 2.07% | 99.93% | 47.70% | 0.6262 | 2.07% | 0 | 99.93% | 53.14% | 1.86% | 0 |

## B2 - leave-one-2018-day-out (train: all 2017 + other 2018 days)

| Test set | Unseen family labels | Sup. recall | Sup. FPR | Sup. F1 | Sup. P@1% | +IF recall | +IF FPR | +IF F1 | +IF P@1% | Anomaly-only TP | +IF-ref recall | +IF-ref FPR | +IF-ref P@1% | IF-ref anomaly-only TP | A recall (2017-only) | A FPR |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| cse_14-02 | - | 39.22% | 13.27% | 0.5035 | 2.90% | 39.22% | 13.27% | 0.5035 | 2.90% | 0 | 39.22% | 13.70% | 2.81% | 0 | 97.99% | 49.50% |
| cse_15-02 | - | 0.27% | 3.56% | 0.0049 | 0.08% | 0.27% | 3.56% | 0.0049 | 0.08% | 0 | 1.07% | 4.07% | 0.26% | 418 | 87.29% | 59.07% |
| cse_16-02 | - | 18.59% | 0.14% | 0.3131 | 57.29% | 18.59% | 0.14% | 0.3131 | 57.29% | 0 | 18.59% | 0.14% | 57.17% | 0 | 50.89% | 4.12% |
| cse_21-02 | - | 59.86% | 95.02% | 0.3064 | 0.63% | 59.86% | 95.02% | 0.3064 | 0.63% | 0 | 59.86% | 95.51% | 0.63% | 0 | 78.47% | 99.55% |
| cse_23-02 | - | 85.87% | 41.52% | 0.0153 | 2.05% | 85.87% | 41.52% | 0.0153 | 2.05% | 0 | 85.87% | 41.84% | 2.03% | 0 | 94.35% | 47.32% |
| cse_02-03 | - | 49.79% | 12.43% | 0.5505 | 3.89% | 49.79% | 12.43% | 0.5505 | 3.89% | 0 | 49.79% | 13.17% | 3.68% | 0 | 99.93% | 47.70% |

## B1 - LODO on 2017 with the 2018 subset added to training

| Test set | Unseen family labels | Sup. recall | Sup. FPR | Sup. F1 | Sup. P@1% | +IF recall | +IF FPR | +IF F1 | +IF P@1% | Anomaly-only TP | +IF-ref recall | +IF-ref FPR | +IF-ref P@1% | IF-ref anomaly-only TP | v5 recall (2017-only) | v5 FPR |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| monday | - | n/a | 0.19% | n/a | n/a | n/a | 2.11% | n/a | n/a | 0 | n/a | 1.35% | n/a | 0 | n/a | 3.84% |
| tuesday | - | 0.00% | 0.08% | 0.0000 | 0.00% | 0.00% | 2.01% | 0.0000 | 0.00% | 0 | 0.00% | 1.38% | 0.00% | 0 | 0.07% | 0.60% |
| wednesday | Heartbleed | 72.46% | 3.89% | 0.8065 | 15.84% | 72.94% | 7.01% | 0.7845 | 9.52% | 821 | 72.89% | 4.93% | 12.99% | 723 | 49.88% | 1.91% |
| thursday | Infiltration, Infiltration - Portscan | 0.30% | 0.14% | 0.0060 | 2.16% | 0.40% | 2.26% | 0.0073 | 0.18% | 71 | 0.92% | 1.12% | 0.83% | 448 | 51.69% | 13.12% |
| friday | Portscan | 62.24% | 0.67% | 0.7636 | 48.26% | 62.24% | 1.06% | 0.7616 | 37.16% | 0 | 62.25% | 1.74% | 26.55% | 44 | 29.64% | 16.89% |

## B3 - all 2017 + 2018 subset -> CICDDoS2019 Portmap

| Test set | Unseen family labels | Sup. recall | Sup. FPR | Sup. F1 | Sup. P@1% | +IF recall | +IF FPR | +IF F1 | +IF P@1% | Anomaly-only TP | +IF-ref recall | +IF-ref FPR | +IF-ref P@1% | IF-ref anomaly-only TP | v5 recall | v5 FPR |
|---|---|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|---:|
| Portmap | Portmap | 86.53% | 9.01% | 0.9266 | 8.85% | 86.63% | 38.96% | 0.9232 | 2.20% | 174 | 86.54% | 11.03% | 7.34% | 21 | 15.61% | 34.47% |

## Per-label recall

| Experiment | Test set | Label | Rows | Supervised | + IF (per-day) | + IF (reference) |
|---|---|---|---:|---:|---:|---:|
| A | cse_14-02 | FTP-BruteForce | 60,000 | 97.60% | 97.60% | 100.00% |
| A | cse_14-02 | SSH-Bruteforce | 60,000 | 98.38% | 98.38% | 99.86% |
| A | cse_15-02 | DoS attacks-GoldenEye | 41,508 | 84.05% | 84.05% | 84.06% |
| A | cse_15-02 | DoS attacks-Slowloris | 10,990 | 99.54% | 99.54% | 99.54% |
| A | cse_16-02 | DoS attacks-Hulk | 60,000 | 1.78% | 1.78% | 1.78% |
| A | cse_16-02 | DoS attacks-SlowHTTPTest | 60,000 | 100.00% | 100.00% | 100.00% |
| A | cse_21-02 | DDOS attack-HOIC | 60,000 | 80.73% | 80.73% | 80.73% |
| A | cse_21-02 | DDOS attack-LOIC-UDP | 1,730 | 0.00% | 0.00% | 0.00% |
| A | cse_23-02 | Brute Force -Web | 362 | 92.82% | 92.82% | 98.62% |
| A | cse_23-02 | Brute Force -XSS | 151 | 98.01% | 98.01% | 98.01% |
| A | cse_23-02 | SQL Injection | 53 | 94.34% | 94.34% | 94.34% |
| A | cse_02-03 | Bot | 60,000 | 99.93% | 99.93% | 99.93% |
| B2 | cse_14-02 | FTP-BruteForce | 60,000 | 78.44% | 78.44% | 78.44% |
| B2 | cse_14-02 | SSH-Bruteforce | 60,000 | 0.01% | 0.01% | 0.01% |
| B2 | cse_15-02 | DoS attacks-GoldenEye | 41,508 | 0.04% | 0.04% | 0.13% |
| B2 | cse_15-02 | DoS attacks-Slowloris | 10,990 | 1.13% | 1.13% | 4.62% |
| B2 | cse_16-02 | DoS attacks-Hulk | 60,000 | 37.18% | 37.18% | 37.18% |
| B2 | cse_16-02 | DoS attacks-SlowHTTPTest | 60,000 | 0.00% | 0.00% | 0.00% |
| B2 | cse_21-02 | DDOS attack-HOIC | 60,000 | 61.59% | 61.59% | 61.59% |
| B2 | cse_21-02 | DDOS attack-LOIC-UDP | 1,730 | 0.00% | 0.00% | 0.00% |
| B2 | cse_23-02 | Brute Force -Web | 362 | 81.77% | 81.77% | 81.77% |
| B2 | cse_23-02 | Brute Force -XSS | 151 | 96.03% | 96.03% | 96.03% |
| B2 | cse_23-02 | SQL Injection | 53 | 84.91% | 84.91% | 84.91% |
| B2 | cse_02-03 | Bot | 60,000 | 49.79% | 49.79% | 49.79% |
| B1 | tuesday | FTP-Patator | 3,972 | 0.00% | 0.00% | 0.00% |
| B1 | tuesday | SSH-Patator | 2,961 | 0.00% | 0.00% | 0.00% |
| B1 | wednesday | DoS GoldenEye | 7,567 | 19.22% | 20.09% | 19.35% |
| B1 | wednesday | DoS Hulk | 158,468 | 76.21% | 76.23% | 76.23% |
| B1 | wednesday | DoS Slowhttptest | 1,740 | 22.59% | 36.09% | 35.11% |
| B1 | wednesday | DoS Slowloris | 3,859 | 45.58% | 58.23% | 57.53% |
| B1 | wednesday | Heartbleed | 11 | 0.00% | 9.09% | 100.00% |
| B1 | thursday | Infiltration | 36 | 5.56% | 94.44% | 88.89% |
| B1 | thursday | Infiltration - Portscan | 71,767 | 0.30% | 0.35% | 0.88% |
| B1 | thursday | Web Attack - Brute Force | 73 | 0.00% | 0.00% | 0.00% |
| B1 | thursday | Web Attack - SQL Injection | 13 | 0.00% | 0.00% | 0.00% |
| B1 | thursday | Web Attack - XSS | 18 | 0.00% | 0.00% | 0.00% |
| B1 | friday | Botnet | 736 | 0.00% | 0.00% | 5.98% |
| B1 | friday | DDoS | 95,144 | 0.39% | 0.39% | 0.39% |
| B1 | friday | Portscan | 159,066 | 99.52% | 99.52% | 99.52% |

## Design

- **not_in_2018_csv:** ['Source Port', 'Flow ID', 'Source IP', 'Destination IP']
- **normalisation:** per-day signed log1p + median/IQR of that day's own finite rows (2018: before sampling)
- **sampling_2018:** stratified random per day: <= 150000 benign, <= 60000 per attack label
- **validation_grouping:** {'2017': 'Flow ID hash', '2018': 'Timestamp|Dst Port hash'}
- **supervised:** HistGradientBoosting as v5; 200k benign + 30k per label sample; threshold FPR<=1% on 20% grouped validation
- **anomaly:** IsolationForest(200, max_samples=512) on benign training rows; threshold 1% FPR on benign validation; fused by OR
- **anomaly_secondary:** same IsolationForest on reference-normalised rows (median/IQR of benign training rows) - ADDED after anomaly_openset_v1 showed per-day scaling inverts anomaly scores on attack-heavy days; secondary
- **experiments:** {'A': 'v5 all-days model (read-only) + iforest(2017 benign) -> each 2018 day', 'B1': 'LODO-2017 with all 2018 subset days added to training', 'B2': 'leave-one-2018-day-out with all 2017 days in training', 'B3': 'all 2017 + 2018 subset -> CICDDoS2019 Portmap'}
- **unseen_definition:** attack labels whose coarse family group (openset_fusion.FAMILY_GROUPS) is absent from training

## Reading these numbers honestly (added after the run)

- **Data-quality finding (measured here, consistent with published audits of CSE-CIC-IDS2018):**
  - All 139,890 `DoS attacks-SlowHTTPTest` rows go to port 21. They form only 55 distinct 72-feature vectors with a median forward payload of 0 bytes, and 55.2% of them are identical to an `FTP-BruteForce` row.
  - `FTP-BruteForce` itself (193,360 rows) has only 54 distinct vectors.
  - These two labels are mostly degenerate, failed connections, so recall on them, high (A: 97.6% / 100%) or zero (B2: 78.4% / 0%), says little about attack detection.
- **A: train on 2017 only, test on 2018. Not usable.**
  - The v5 all-days model fires on **47-60% of 2018 benign rows** on five of the six days, and on 99.6% on 21-02. Its recall (51-99.9%) therefore mostly reflects flagging everything, not skill; precision at 1% prevalence is at most 11%.
  - Causes: extractor shift (corrected vs original CICFlowMeter) plus network shift, and per-day normalisation on 21-02, which is 65% HOIC.
  - DoS-Hulk recall is 1.8% and LOIC-UDP 0%.
  - The anomaly path adds nothing in its per-day form. In its reference form it adds a few thousand rows on 14-02, at +2.4 pts FPR.
- **B2: leave one 2018 day out, training on all of 2017 plus the other 2018 days.**
  - Adding 2018 training data cuts FPR sharply (14-02 49.5% -> 13.3%, 15-02 59.1% -> 3.6%, 16-02 4.1% -> 0.1%, 02-03 47.7% -> 12.4%).
  - Recall collapses at the same time for the held-out families: Bot 99.9% -> 49.8%, GoldenEye 84% -> 0.04%, Slowloris 99.5% -> 1.1%.
  - 21-02 (95.0%) and 23-02 (41.5%) keep very high FPR.
  - Net effect: fewer false alarms, but no reliable detection of a held-out 2018 attack day.
- **B1: 2017 leave-one-day-out with the 2018 subset added to training. Mixed, not a uniform improvement over v5.**
  - FPR drops a lot on every day: Monday 3.84% -> 0.19%, Thursday 13.12% -> 0.14%, Friday 16.89% -> 0.67%.
  - **Wednesday improves:** 49.9% -> 72.5% recall, at 3.9% FPR.
  - **Friday improves overall:** 29.6% -> 62.2%, because Portscan now reaches 99.5%. But DDoS falls from 77.6% to 0.4%, even though 2018 HOIC/LOIC DDoS is in training. 2018 DDoS does not look like 2017 DDoS in flow features.
  - **Thursday collapses:** 51.7% -> 0.3%.
  - **Tuesday (Patator) stays at 0%,** even with 2018 FTP/SSH brute force in training (see the data-quality finding).
- **B3: all 2017 plus the 2018 subset, tested on CICDDoS2019 Portmap. The clearest positive result in Phase 2's external tests.**
  - 86.53% recall at 9.01% FPR, F1 0.927, against v5 (2017 only) at 15.61% / 34.47%.
  - Caveats:
    - Portmap has only 4,697 benign rows, so its FPR is estimated on a small sample (95% interval roughly +/-0.8 pts).
    - Portmap is 97% attack, so per-capture normalisation sees mostly attack traffic.
    - Precision at 1% prevalence is still only 8.9%.
    - This is one external capture and one attack type. It should be confirmed on other CICDDoS2019 reflection types before any claim beyond "adding a second dataset made Portmap detectable".
- **The anomaly layer gives no cross-year benefit.**
  - Per-day IF: at most 821 extra true positives (B1 Wednesday), at +3.1 pts FPR.
  - Reference IF: at most 2,327 extra true positives (A 14-02), at +2.4 pts FPR.
  - This matches step 1: benign-only novelty detection needs a site-specific benign baseline.
- **Overall:**
  - Cross-dataset training is the most promising lever found so far. It lowers false alarms and lifts Portmap from 15.6% to 86.5% recall.
  - But cross-year transfer is strongly family-dependent and unstable, confounded by extractor shift and by known 2018 label defects.
  - No configuration reaches operational precision.
  - **Nothing is deployed.** v4 stays the frozen production model with its documented limits.
