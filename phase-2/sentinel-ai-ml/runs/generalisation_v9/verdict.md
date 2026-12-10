Destination-side context (per target host: distinct destination ports, distinct sources, same-port share, time span over its last 100 flows) fixes the weakness found in v8, but at a cost on Botnet. At 1% benign FPR, supervised Hybrid, each family held out of training:

- **PortScan:** v7 step 2 84.0% (16.6-44.0% when attack flows are spread over 10 to unique fake sources) -> v9 c 98.6% (95.8-95.9% multi-source), v9 d 95.8% (95.8-96.0%). Distributed scanning is now caught.
- **Patator:** 83.7% (about 70% multi-source) -> c 93.9%, d 98.8% (99.0% multi-source).
- **DoS, DDoS, WebAttack:** 100% in every variant and perturbation. Infiltration (36 rows): 91.7% -> c 94.4%, d 91.7%.
- **Botnet (736 rows): 96.7% -> c 29.5%, d 12.2%.** Botnet recall rises again (84-99%) only when its flows are given many fake sources, which makes the C2 host look like a scan target; with the real few-bot traffic the destination features make Botnet look like normal client-server traffic. This is a real regression, not a test artefact.
- Benign FPR stays at 0.97-1.13% in every setting. At 5% FPR with the anomaly layer, Botnet is c 89.3% / d 68.5% on original sources.

No single variant dominates: v9 d is the most robust to source spreading and the best for Patator, v7 step 2 is best for Botnet. A combination of the two (for example averaging or OR-ing their scores with the FPR budget split between them) is the obvious next experiment.

Caveats: v7 and v9 de-duplicate and split on their own feature vectors, so test rows differ (unseen PortScan 39,913 vs 60,000 capped rows); and in CICIDS2017 most attacks target the same few hosts, so destination features may partly learn "this host is under attack" rather than the attack pattern itself. Research only; frozen production models were re-hashed unchanged after both runs.
