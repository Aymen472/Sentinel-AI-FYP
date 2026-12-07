**Nothing here is deployed. Frozen v4 (CICIDS), UNSW v3 and Phase 4 are unchanged (42 files re-hashed after every step). Phase 2-7 numbers do not change.**

1. **Within one network, the Hybrid often detects attack families it never saw - but not all of them.**
   - UNSW-NB15 (part 4), supervised Hybrid alone at 1% benign-validation FPR: unseen Exploits 98.3%, DoS 99.8%, Backdoor 100%, Reconnaissance 98.4%, Shellcode 98.1%, Analysis 84.8%, Worms 95.3% (43 rows); Fuzzers 58.6%, Generic 69.7%.
   - CICIDS2017, same setting: unseen DDoS 100%, DoS 98.8%, Botnet 95.9%, Infiltration 91.7% (36 rows); Patator 57.4%; WebAttack 16.4%; **PortScan 0.34%**.
   - At a 5% budget the fused decision reaches 98-100% on every unseen family except CICIDS PortScan (4.3%), at 4.4-6.0% measured benign test FPR.
   - When the same family IS in training (reference model), recall is 95-100% at <= 1.1% FPR for every family except UNSW Fuzzers (78.0%) and Analysis (85.2%). The gap between that and the unseen numbers is the honest "zero-day" cost.
2. **The pre-registered primary (fused supervised OR anomaly at a 1% total budget) is a negative result.** Splitting the 1% budget gives the anomaly path 0.5%, which tightens the supervised threshold. The fusion therefore loses recall against the supervised model alone: CICIDS DoS 98.8% -> 76.7%, Botnet 95.9% -> 58.8%; UNSW Generic 69.7% -> 17.4%, Fuzzers 58.6% -> 43.6%. The anomaly path added few unique detections at this budget (0-206 rows per family). At the 5% budget the fusion is what reaches 98-100%.
3. **The anomaly layer ranks well but its 0.5-1% threshold is too strict.** Benign-only AUROC is 0.89-0.995 on unseen families (CICIDS PortScan 0.982), yet the anomaly path alone catches only 0-92% of a family at 1% (CICIDS PortScan 1.6%). Scan flows sit just above normal traffic.
4. **UNSW TTL artefact check.** Dropping sttl/dttl/ct_state_ttl barely changes most families. Unseen Generic falls from 69.7% to 3.1% (supervised, 1%) but is still 100% at 5%.
5. **Cross-dataset transfer does not work without the target's own benign baseline.**
   - Unseen, trained on CICIDS2017 and scored on UNSW-NB15: supervised AUROC 0.443; fused 16.3% recall at 10.7% FPR.
   - Unseen, trained on UNSW-NB15 and scored on CICIDS2017: supervised AUROC 0.128 (inverted); fused 92.7% recall only at 78.1% FPR.
   - With 1% of the target's benign rows used to re-normalise and set thresholds (no attack labels), CICIDS -> UNSW reaches **81.7% recall at 0.75% FPR**. UNSW -> CICIDS still fails (0.55% at 1.17%).
   - The 12 common features also differ in definition (payload vs header-inclusive bytes).
6. **Thesis-safe claim:** "In leave-one-attack-family-out tests on CICIDS2017 and UNSW-NB15, the Hybrid detects most attack families never seen in training (e.g. DDoS 100%, DoS 98.8%, Exploits 98.3% at 1% FPR; 98-100% for 15 of 16 families at a ~5% FPR budget). At 1% FPR the exceptions are port scans (0.3%), web attacks (16%) and brute-force (57%); at ~5% only port scans remain undetected (4.3%). Detection does not transfer to a different network without a short benign baseline of that network."
   - Do not claim general zero-day detection on unknown networks.

Caveats:
- UNSW uses only part 4 of the raw release (the official train/test CSVs are not on this machine).
- Held-out family test sets are capped at 60,000 random rows.
- Families under 100 rows (CICIDS Infiltration 36, UNSW Worms 43) are flagged small-n.
- Splits group by Flow ID (CICIDS) or by exact model-input duplicate (UNSW). Benign test rows come from the same captures as the training rows, so the unseen-family results are within-network.
