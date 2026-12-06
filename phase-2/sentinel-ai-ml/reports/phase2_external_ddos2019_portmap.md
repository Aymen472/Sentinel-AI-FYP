# Frozen external CICDDoS2019 Portmap check

This is a limited external transfer check, conditional on mirror provenance and feature compatibility. It is not independent proof of all-family/live-network reliability.

- Complete file: `03-11/Portmap.csv`, selected by size before labels/predictions.
- Mirror: `baalajimaestro/CICDDoS2019` at `1b3677ee26ba69caa5a9c1ba91cc75cec7ad976e`. Entire file SHA256 matches mirror LFS metadata; official-source identity not independently verified.
- Required features: 79 present; duration/rate consistency supports microsecond units. Exact CICFlowMeter build parity remains unverified.
- Frozen threshold: 0.991218388080597. No model fitting, feature replacement, or threshold tuning.
- Raw rows: 191694; rejected nonfinite/nonnumeric/unlabeled rows: 9800.
- Valid-row accuracy: 2.5900%; attack recall: 0.0113%; attack precision: 76.9231%; FPR: 0.1277%.
- False-positive flows: 6; missed attacks: 177177.
- Prior CICIDS exact-feature overlaps: 0; intra-file repeated feature rows: 34.

## Source labels

- BENIGN: 4697 rows; predicted attack 6; attack recall N/A.
- Portmap: 177197 rows; predicted attack 20; attack recall 0.0113%.

## Limits

Rejected rows are excluded from metrics and counted by label in results.json. Overlap-excluded and duplicate-excluded sensitivity metrics are also saved. No 50-alerts/day claim: this is one attack-file capture, not verified 24-hour traffic. Bot and DoS Hulk are not independently certified by this check. This file is now consumed test evidence; future tuning must not turn it into a purported untouched test. CSE adaptation was not extended.

Dataset citation: Iman Sharafaldin, Arash Habibi Lashkari, Saqib Hakak, Ali A. Ghorbani, Developing Realistic Distributed Denial of Service (DDoS) Attack Dataset and Taxonomy, IEEE ICCST, 2019. https://www.unb.ca/cic/datasets/ddos-2019.html

## Overlap sensitivity

| Population | Rows | Attack recall | FPR | FP | FN |
|---|---:|---:|---:|---:|---:|
| All valid rows | 181894 | 0.0113% | 0.1277% | 6 | 177177 |
| Exclude prior CICIDS feature matches | 181894 | 0.0113% | 0.1277% | 6 | 177177 |
| Also deduplicate external feature vectors | 181860 | 0.0113% | 0.1278% | 6 | 177145 |

Count reconciliation and unchanged model/config/threshold hashes passed verification. Exact feature matching is a conservative overlap check, not proof of collection independence.
