# Phase 2 v9 - destination-side context features and multi-source robustness

Status: **RESEARCH ONLY - not deployed; production v4 / UNSW v3 / Phase 4 untouched**. Protocol frozen 2026-12-09T15:57:30.419828+00:00. Variants: **c** = 72 flow + 6 v7 context + 5 dst-context; **d** = 72 flow + v7 ctx_dst, ctx_dst_sport + 5 dst-context (no source-keyed counts). Destination features over each target host's last 100 flows: dctx_n, dctx_dports, dctx_srcs, dctx_same_dport, dctx_log_span_s.

Each variant de-duplicates and splits on its own model-input vector, so test rows differ between v7 and v9 (for example unseen PortScan: v7 step 2 39,913 rows, v9 c 60,000 rows, v9 d 60,000 rows; test rows per family are capped at 60,000).

## Verdict (written after reading the numbers)

Destination-side context (per target host: distinct destination ports, distinct sources, same-port share, time span over its last 100 flows) fixes the weakness found in v8, but at a cost on Botnet. At 1% benign FPR, supervised Hybrid, each family held out of training:

- **PortScan:** v7 step 2 84.0% (16.6-44.0% when attack flows are spread over 10 to unique fake sources) -> v9 c 98.6% (95.8-95.9% multi-source), v9 d 95.8% (95.8-96.0%). Distributed scanning is now caught.
- **Patator:** 83.7% (about 70% multi-source) -> c 93.9%, d 98.8% (99.0% multi-source).
- **DoS, DDoS, WebAttack:** 100% in every variant and perturbation. Infiltration (36 rows): 91.7% -> c 94.4%, d 91.7%.
- **Botnet (736 rows): 96.7% -> c 29.5%, d 12.2%.** Botnet recall rises again (84-99%) only when its flows are given many fake sources, which makes the C2 host look like a scan target; with the real few-bot traffic the destination features make Botnet look like normal client-server traffic. This is a real regression, not a test artefact.
- Benign FPR stays at 0.97-1.13% in every setting. At 5% FPR with the anomaly layer, Botnet is c 89.3% / d 68.5% on original sources.

No single variant dominates: v9 d is the most robust to source spreading and the best for Patator, v7 step 2 is best for Botnet. A combination of the two (for example averaging or OR-ing their scores with the FPR budget split between them) is the obvious next experiment.

Caveats: v7 and v9 de-duplicate and split on their own feature vectors, so test rows differ (unseen PortScan 39,913 vs 60,000 capped rows); and in CICIDS2017 most attacks target the same few hosts, so destination features may partly learn "this host is under attack" rather than the attack pattern itself. Research only; frozen production models were re-hashed unchanged after both runs.


## Unseen-family recall, 1% FPR, supervised, original source IPs

| Family | v7 step 2 | v9 c | v9 d |
|---|---:|---:|---:|
| PortScan | 84.0% | 98.6% | 95.8% |
| DoS | 100.0% | 100.0% | 100.0% |
| DDoS | 100.0% | 100.0% | 100.0% |
| Patator | 83.7% | 93.9% | 98.8% |
| Botnet | 96.7% | 29.5% | 12.2% |
| WebAttack | 100.0% | 100.0% | 100.0% |
| Infiltration | 91.7% | 94.4% | 91.7% |
| mean benign FPR | 1.04% | 1.03% | 0.99% |

## Unseen-family recall, 1% FPR, supervised, attack spread over 10 sources

| Family | v7 step 2 | v9 c | v9 d |
|---|---:|---:|---:|
| PortScan | 16.6% | 95.9% | 95.8% |
| DoS | 100.0% | 100.0% | 100.0% |
| DDoS | 100.0% | 100.0% | 100.0% |
| Patator | 71.1% | 96.8% | 99.0% |
| Botnet | 99.0% | 84.4% | 12.2% |
| WebAttack | 100.0% | 100.0% | 100.0% |
| Infiltration | 94.4% | 100.0% | 91.7% |
| mean benign FPR | 1.04% | 1.05% | 1.00% |

## Unseen-family recall, 1% FPR, supervised, new source per attack flow

| Family | v7 step 2 | v9 c | v9 d |
|---|---:|---:|---:|
| PortScan | 44.0% | 95.9% | 96.0% |
| DoS | 100.0% | 100.0% | 100.0% |
| DDoS | 100.0% | 100.0% | 100.0% |
| Patator | 69.6% | 98.8% | 99.0% |
| Botnet | 99.7% | 99.3% | 88.9% |
| WebAttack | 100.0% | 100.0% | 100.0% |
| Infiltration | 94.4% | 100.0% | 100.0% |
| mean benign FPR | 1.04% | 1.05% | 1.00% |

## Unseen-family recall, 5% FPR, + anomaly, original source IPs

| Family | v7 step 2 | v9 c | v9 d |
|---|---:|---:|---:|
| PortScan | 95.8% | 99.4% | 98.4% |
| DoS | 100.0% | 100.0% | 100.0% |
| DDoS | 100.0% | 100.0% | 100.0% |
| Patator | 99.9% | 99.9% | 100.0% |
| Botnet | 99.6% | 89.3% | 68.5% |
| WebAttack | 100.0% | 100.0% | 100.0% |
| Infiltration | 97.2% | 100.0% | 100.0% |
| mean benign FPR | 5.09% | 4.93% | 4.96% |

## Unseen-family recall, 5% FPR, + anomaly, attack spread over 10 sources

| Family | v7 step 2 | v9 c | v9 d |
|---|---:|---:|---:|
| PortScan | 89.3% | 98.9% | 98.4% |
| DoS | 100.0% | 100.0% | 100.0% |
| DDoS | 100.0% | 100.0% | 100.0% |
| Patator | 99.8% | 100.0% | 100.0% |
| Botnet | 100.0% | 99.7% | 69.7% |
| WebAttack | 100.0% | 100.0% | 100.0% |
| Infiltration | 100.0% | 100.0% | 100.0% |
| mean benign FPR | 5.09% | 4.97% | 4.99% |

## Unseen-family recall, 5% FPR, + anomaly, new source per attack flow

| Family | v7 step 2 | v9 c | v9 d |
|---|---:|---:|---:|
| PortScan | 94.9% | 98.5% | 98.5% |
| DoS | 100.0% | 100.0% | 100.0% |
| DDoS | 100.0% | 100.0% | 100.0% |
| Patator | 99.8% | 100.0% | 100.0% |
| Botnet | 100.0% | 99.9% | 99.7% |
| WebAttack | 100.0% | 100.0% | 100.0% |
| Infiltration | 100.0% | 100.0% | 100.0% |
| mean benign FPR | 5.09% | 4.98% | 5.00% |
