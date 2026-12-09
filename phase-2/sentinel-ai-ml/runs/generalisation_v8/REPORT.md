# Phase 2 v8 - multi-source robustness and joint CICIDS2017 + UNSW-NB15 training

Status: **RESEARCH ONLY - not deployed; production v4 / UNSW v3 / Phase 4 untouched**. Protocol frozen 2026-12-08T01:18:36.167134+00:00 (amendments recorded in protocol.json and protocol_joint.json before the affected runs). Frozen production model hashes are re-checked at the end of every run.

## Verdict (written after reading the numbers)

**Experiment 1 (multi-source).** The v7 step-2 model keeps DoS, DDoS and WebAttack at about 100% unseen recall at 1% FPR when attack flows are spread over 10, 100, 1000 or per-flow fake source IPs; Botnet (96.7% -> 99.0-99.7%) and Infiltration (91.7% -> 94.4%) rise slightly. Two families depend on the single-attacker signal: Patator falls from 83.7% to about 70%, and PortScan from 84.0% to 16.6-44.0%. At the 5% fused setting PortScan stays at 89.3-94.9% and all other families at 99.8-100%. Benign FPR is unchanged (about 1.04%). Conclusion: the step-2 PortScan figure is not robust to distributed scanning; v9 tests destination-side context features to address this.

**Experiment 2 (joint CICIDS2017 + UNSW-NB15, 17 common features).** With one shared threshold the per-dataset FPR was very uneven (about 0.03% on CICIDS, 2% on UNSW), which made CICIDS recall fall and UNSW recall rise for reasons unrelated to learning; those numbers are kept but are not a fair comparison. With a separate threshold per dataset (step 8, same trained models), at about 1% FPR on each dataset:
- UNSW-NB15 unseen families, pooled: joint 69.3% vs single-dataset 65.8% (Generic 33.8% vs 26.0%, Exploits 92.8% vs 88.6%).
- CICIDS2017 unseen families, pooled: joint 98.0% vs single-dataset 98.5% (Botnet 95.5% vs 90.6%, but Patator 69.4% vs 82.9% and Infiltration 63.9% vs 86.1%, the latter on 36 rows).
- DoS held out of BOTH datasets: 98.4% (CICIDS) and 96.6% (UNSW) at 1%; 100% / 100% at 5%.
- At 5% FPR with the anomaly layer every setting reaches 98.4-99.9% pooled.

So one joint model can serve both networks at an equal false-alarm budget with a small gain on UNSW and a small loss on CICIDS; it needs each site's own normal traffic to set the threshold. It does not remove the cross-dataset limitation: a CICIDS-only model thresholded on CICIDS normal traffic flags 46.2% of UNSW normal traffic, so a new network still needs local normal-traffic calibration.

All runs are research only; the deployed v4 / UNSW v3 / Phase 4 models were re-hashed unchanged after every run.


## Experiment 1: multi-source robustness (v7 step 2 model, attack source IPs re-assigned at test time)

### 1% FPR, supervised

| Unseen family | rows | 1 source | 10 | 100 | 1000 | unique |
|---|---|---|---|---|---|---|
| DoS | 60,000 | 100.0% | 100.0% | 100.0% | 100.0% | 100.0% |
| DDoS | 60,000 | 100.0% | 100.0% | 100.0% | 100.0% | 100.0% |
| PortScan | 39,913 | 84.0% | 16.6% | 27.5% | 41.7% | 44.0% |
| Patator | 6,933 | 83.7% | 71.1% | 69.7% | 69.6% | 69.6% |
| Botnet | 736 | 96.7% | 99.0% | 99.7% | 99.7% | 99.7% |
| WebAttack | 104 | 100.0% | 100.0% | 100.0% | 100.0% | 100.0% |
| Infiltration | 36 | 91.7% | 94.4% | 94.4% | 94.4% | 94.4% |
| benign FPR (last fold) | | 1.04% | 1.04% | 1.04% | 1.04% | 1.04% |

### 5% FPR, + anomaly

| Unseen family | rows | 1 source | 10 | 100 | 1000 | unique |
|---|---|---|---|---|---|---|
| DoS | 60,000 | 100.0% | 100.0% | 100.0% | 100.0% | 100.0% |
| DDoS | 60,000 | 100.0% | 100.0% | 100.0% | 100.0% | 100.0% |
| PortScan | 39,913 | 95.8% | 89.3% | 93.7% | 94.8% | 94.9% |
| Patator | 6,933 | 99.9% | 99.8% | 99.8% | 99.8% | 99.8% |
| Botnet | 736 | 99.6% | 100.0% | 100.0% | 100.0% | 100.0% |
| WebAttack | 104 | 100.0% | 100.0% | 100.0% | 100.0% | 100.0% |
| Infiltration | 36 | 97.2% | 100.0% | 100.0% | 100.0% | 100.0% |
| benign FPR (last fold) | | 5.03% | 5.03% | 5.03% | 5.03% | 5.03% |

## Experiment 2: joint training on CICIDS2017 + UNSW-NB15 (17 common features)

Weights {'random_forest': 0.45, 'xgboost': 0.35, 'dnn': 0.2} (mean of the two dataset weightings). Each dataset normalised by its own benign training rows. FPR is measured on each dataset's own normal test rows.

### Unseen family recall, 1% FPR, supervised

| Held-out family | rows | joint, shared threshold | FPR | joint, per-dataset threshold | FPR | single-dataset | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|
| CIC:DoS | 60,000 | 55.8% | 0.02% | 99.8% | 1.02% | 99.4% | 1.02% |
| CIC:DDoS | 60,000 | 100.0% | 0.03% | 100.0% | 1.06% | 100.0% | 1.03% |
| CIC:PortScan | 32,211 | 9.5% | 0.01% | 97.0% | 1.11% | 97.3% | 1.06% |
| CIC:Patator | 6,933 | 0.0% | 0.04% | 69.4% | 0.95% | 82.9% | 1.00% |
| UNSW:Exploits | 6,677 | 96.8% | 2.00% | 92.8% | 0.96% | 88.6% | 0.94% |
| UNSW:Generic | 5,217 | 79.4% | 2.04% | 33.8% | 0.93% | 26.0% | 0.95% |
| UNSW:Fuzzers | 4,510 | 62.6% | 1.80% | 45.4% | 1.02% | 45.3% | 0.99% |
| UNSW:Reconnaissance | 2,388 | 100.0% | 2.06% | 99.2% | 0.94% | 98.6% | 0.95% |
| UNSW:DoS | 1,291 | 99.7% | 2.06% | 96.0% | 0.94% | 94.1% | 0.94% |
| CIC:Botnet | 736 | 0.0% | 0.03% | 95.5% | 1.01% | 90.6% | 1.00% |
| UNSW:Backdoor | 459 | 99.8% | 2.05% | 98.9% | 0.93% | 98.3% | 0.94% |
| UNSW:Analysis | 457 | 86.0% | 1.97% | 79.9% | 0.95% | 76.8% | 0.97% |
| UNSW:Shellcode | 357 | 100.0% | 2.06% | 98.3% | 0.94% | 96.6% | 0.96% |
| CIC:WebAttack | 104 | 8.7% | 0.03% | 94.2% | 1.10% | 96.2% | 1.07% |
| UNSW:Worms | 40 | 97.5% | 2.03% | 95.0% | 0.96% | 95.0% | 0.98% |
| CIC:Infiltration | 36 | 5.6% | 0.03% | 63.9% | 0.94% | 86.1% | 1.02% |

Pooled over each dataset's held-out families:

| Dataset | model | recall | mean FPR |
|---|---|---:|---:|
| CIC | joint, shared threshold | 60.3% | 0.03% |
| CIC | joint, per-dataset threshold | 98.0% | 1.03% |
| CIC | single-dataset | 98.5% | 1.03% |
| UNSW | joint, shared threshold | 85.8% | 2.01% |
| UNSW | joint, per-dataset threshold | 69.3% | 0.95% |
| UNSW | single-dataset | 65.8% | 0.96% |

### Unseen family recall, 5% FPR, + anomaly

| Held-out family | rows | joint, shared threshold | FPR | joint, per-dataset threshold | FPR | single-dataset | FPR |
|---|---:|---:|---:|---:|---:|---:|---:|
| CIC:DoS | 60,000 | 100.0% | 3.57% | 100.0% | 5.12% | 100.0% | 5.03% |
| CIC:DDoS | 60,000 | 100.0% | 3.35% | 100.0% | 5.00% | 100.0% | 4.89% |
| CIC:PortScan | 32,211 | 99.4% | 3.37% | 99.7% | 5.00% | 99.5% | 5.03% |
| CIC:Patator | 6,933 | 99.5% | 3.48% | 100.0% | 4.98% | 98.1% | 5.03% |
| UNSW:Exploits | 6,677 | 100.0% | 6.76% | 100.0% | 5.06% | 100.0% | 5.02% |
| UNSW:Generic | 5,217 | 100.0% | 6.51% | 100.0% | 5.02% | 100.0% | 4.97% |
| UNSW:Fuzzers | 4,510 | 95.7% | 6.68% | 92.5% | 4.98% | 94.3% | 4.91% |
| UNSW:Reconnaissance | 2,388 | 100.0% | 6.64% | 100.0% | 5.10% | 100.0% | 5.01% |
| UNSW:DoS | 1,291 | 100.0% | 6.36% | 100.0% | 5.06% | 100.0% | 5.06% |
| CIC:Botnet | 736 | 100.0% | 3.47% | 100.0% | 4.96% | 100.0% | 4.92% |
| UNSW:Backdoor | 459 | 100.0% | 6.66% | 100.0% | 5.06% | 100.0% | 4.95% |
| UNSW:Analysis | 457 | 100.0% | 6.85% | 100.0% | 5.02% | 100.0% | 4.95% |
| UNSW:Shellcode | 357 | 100.0% | 6.49% | 100.0% | 5.06% | 100.0% | 4.98% |
| CIC:WebAttack | 104 | 99.0% | 3.39% | 100.0% | 5.05% | 100.0% | 4.89% |
| UNSW:Worms | 40 | 100.0% | 6.37% | 100.0% | 5.01% | 100.0% | 4.98% |
| CIC:Infiltration | 36 | 91.7% | 3.23% | 94.4% | 5.01% | 91.7% | 4.99% |

Pooled over each dataset's held-out families:

| Dataset | model | recall | mean FPR |
|---|---|---:|---:|
| CIC | joint, shared threshold | 99.9% | 3.41% |
| CIC | joint, per-dataset threshold | 99.9% | 5.02% |
| CIC | single-dataset | 99.8% | 4.97% |
| UNSW | joint, shared threshold | 99.1% | 6.59% |
| UNSW | joint, per-dataset threshold | 98.4% | 5.04% |
| UNSW | single-dataset | 98.8% | 4.98% |

- DoS held out of BOTH datasets (shared threshold): CIC DoS 52.3% / UNSW DoS 99.6% at 1%; 100.0% / 100.0% at 5%.
- DoS held out of BOTH datasets (per-dataset threshold): CIC DoS 98.4% / UNSW DoS 96.6% at 1%; 100.0% / 100.0% at 5%.
- Cross-dataset check: the CIC-only model, thresholded on CIC normal traffic, flags 46.2% of UNSW normal traffic (target FPR 1%).
- Cross-dataset check: the UNSW-only model, thresholded on UNSW normal traffic, flags 0.7% of CIC normal traffic (target FPR 1%).
