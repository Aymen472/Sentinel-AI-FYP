# Phase 2 v10 - score fusion of the v7-feature and v9 d-feature Hybrids

Status: **RESEARCH ONLY - not deployed; production v4 / UNSW v3 / Phase 4 untouched**. Protocol frozen 2026-12-10T01:10:58.074714+00:00. Models: A = 72 flow + 6 v7 context; B = 72 flow + ctx_dst, ctx_dst_sport + 5 dst context. Both trained on identical rows (v9 c vector (union of A and B), salt cicids-v9); thresholds on benign validation rows only. The run was interrupted after 6 folds by a PC shutdown and resumed for the remaining 2 (each fold seeds its own RNG, so results do not depend on order).

## Verdict (written after reading the numbers)

Averaging the scores of the two Hybrids (model A on v7 step-2 features, model B on v9 d destination features) gives the most balanced unseen-family detector so far on CICIDS2017. At 1% benign FPR, each family held out of training:

- **Fused (mean):** PortScan 96.9% (95.5-95.7% when the attack is spread over 10 or per-flow sources), Botnet 96.9% (99.6-100%), Patator 79.3% (77.8-78.9%), DoS / DDoS / WebAttack 100%, Infiltration 91.7% (36 rows). Pooled unseen recall 98.2% (97.8% multi-source) at about 1.0% FPR.
- **A alone** loses PortScan under source spreading (97.9% -> 80.8% with a new source per flow) and is weakest on Patator (63.0%). **B alone** is the most robust to source spreading but weaker on Botnet (77.6%). The fusion keeps most of each model's strength; max-percentile fusion is close but worse on Patator (70.7%).
- At 5% FPR every family is at 98.3-100% for the fused model, in every source setting.

**Variance across splits (an honest limitation):** on this split, model A (the v7 step-2 feature set) reaches 97.9% on unseen PortScan, while the same feature set on v7's own split gave 84.0%; Patator ranges from 63% to 99% across v7/v9/v10 splits for similar models. Single-split results for the smaller families therefore carry several points of uncertainty, and repeating the study over several split salts would be needed before quoting one number as final.

Other caveats are unchanged: CICIDS2017 attacks target few hosts, so destination features may partly learn the victim host; the anomaly layer was not used in v10; everything is research only and the frozen production models were re-hashed unchanged.


## Unseen-family recall, 1% FPR, original source IPs

| Family | rows | A: v7 features | B: v9 d features | fused: max percentile | fused: mean score |
|---|---:|---:|---:|---:|---:|
| PortScan | 60,000 | 97.9% | 95.7% | 96.9% | 96.9% |
| DoS | 60,000 | 100.0% | 99.9% | 100.0% | 100.0% |
| DDoS | 60,000 | 100.0% | 100.0% | 100.0% | 100.0% |
| Patator | 6,933 | 63.0% | 78.3% | 70.7% | 79.3% |
| Botnet | 736 | 97.3% | 77.6% | 96.9% | 96.9% |
| WebAttack | 104 | 100.0% | 100.0% | 100.0% | 100.0% |
| Infiltration | 36 | 94.4% | 94.4% | 94.4% | 91.7% |
| **pooled** | | 97.9% | 97.7% | 97.9% | 98.2% |
| mean benign FPR | | 1.01% | 0.98% | 1.00% | 0.99% |

## Unseen-family recall, 1% FPR, attack spread over 10 sources

| Family | rows | A: v7 features | B: v9 d features | fused: max percentile | fused: mean score |
|---|---:|---:|---:|---:|---:|
| PortScan | 60,000 | 93.3% | 96.0% | 95.6% | 95.5% |
| DoS | 60,000 | 100.0% | 99.9% | 100.0% | 100.0% |
| DDoS | 60,000 | 100.0% | 100.0% | 100.0% | 100.0% |
| Patator | 6,933 | 53.7% | 90.5% | 67.2% | 78.9% |
| Botnet | 736 | 100.0% | 80.0% | 99.3% | 99.6% |
| WebAttack | 104 | 100.0% | 100.0% | 100.0% | 100.0% |
| Infiltration | 36 | 97.2% | 94.4% | 97.2% | 94.4% |
| **pooled** | | 96.1% | 98.3% | 97.4% | 97.8% |
| mean benign FPR | | 1.01% | 0.99% | 1.00% | 0.99% |

## Unseen-family recall, 1% FPR, new source per attack flow

| Family | rows | A: v7 features | B: v9 d features | fused: max percentile | fused: mean score |
|---|---:|---:|---:|---:|---:|
| PortScan | 60,000 | 80.8% | 97.2% | 95.8% | 95.7% |
| DoS | 60,000 | 100.0% | 100.0% | 100.0% | 100.0% |
| DDoS | 60,000 | 100.0% | 100.0% | 100.0% | 100.0% |
| Patator | 6,933 | 49.8% | 90.5% | 67.1% | 77.8% |
| Botnet | 736 | 100.0% | 97.8% | 99.7% | 100.0% |
| WebAttack | 104 | 100.0% | 100.0% | 100.0% | 100.0% |
| Infiltration | 36 | 97.2% | 97.2% | 97.2% | 97.2% |
| **pooled** | | 92.0% | 98.7% | 97.4% | 97.8% |
| mean benign FPR | | 1.01% | 0.99% | 1.00% | 0.99% |

## Unseen-family recall, 5% FPR, original source IPs

| Family | rows | A: v7 features | B: v9 d features | fused: max percentile | fused: mean score |
|---|---:|---:|---:|---:|---:|
| PortScan | 60,000 | 99.0% | 96.7% | 99.2% | 99.2% |
| DoS | 60,000 | 100.0% | 100.0% | 100.0% | 100.0% |
| DDoS | 60,000 | 100.0% | 100.0% | 100.0% | 100.0% |
| Patator | 6,933 | 98.2% | 98.0% | 100.0% | 100.0% |
| Botnet | 736 | 100.0% | 94.8% | 100.0% | 100.0% |
| WebAttack | 104 | 100.0% | 100.0% | 100.0% | 100.0% |
| Infiltration | 36 | 100.0% | 100.0% | 97.2% | 100.0% |
| **pooled** | | 99.6% | 98.8% | 99.7% | 99.7% |
| mean benign FPR | | 4.89% | 4.93% | 4.93% | 4.93% |

## Unseen-family recall, 5% FPR, attack spread over 10 sources

| Family | rows | A: v7 features | B: v9 d features | fused: max percentile | fused: mean score |
|---|---:|---:|---:|---:|---:|
| PortScan | 60,000 | 97.6% | 97.0% | 98.3% | 98.3% |
| DoS | 60,000 | 100.0% | 100.0% | 100.0% | 100.0% |
| DDoS | 60,000 | 100.0% | 100.0% | 100.0% | 100.0% |
| Patator | 6,933 | 96.8% | 99.7% | 100.0% | 100.0% |
| Botnet | 736 | 100.0% | 95.7% | 100.0% | 100.0% |
| WebAttack | 104 | 100.0% | 100.0% | 100.0% | 100.0% |
| Infiltration | 36 | 100.0% | 100.0% | 100.0% | 100.0% |
| **pooled** | | 99.1% | 99.0% | 99.5% | 99.5% |
| mean benign FPR | | 4.89% | 4.97% | 4.96% | 4.97% |

## Unseen-family recall, 5% FPR, new source per attack flow

| Family | rows | A: v7 features | B: v9 d features | fused: max percentile | fused: mean score |
|---|---:|---:|---:|---:|---:|
| PortScan | 60,000 | 98.4% | 99.9% | 99.9% | 99.9% |
| DoS | 60,000 | 100.0% | 100.0% | 100.0% | 100.0% |
| DDoS | 60,000 | 100.0% | 100.0% | 100.0% | 100.0% |
| Patator | 6,933 | 96.3% | 100.0% | 100.0% | 100.0% |
| Botnet | 736 | 100.0% | 99.9% | 100.0% | 100.0% |
| WebAttack | 104 | 100.0% | 100.0% | 100.0% | 100.0% |
| Infiltration | 36 | 100.0% | 100.0% | 100.0% | 100.0% |
| **pooled** | | 99.3% | 100.0% | 100.0% | 100.0% |
| mean benign FPR | | 4.89% | 4.97% | 4.97% | 4.97% |
