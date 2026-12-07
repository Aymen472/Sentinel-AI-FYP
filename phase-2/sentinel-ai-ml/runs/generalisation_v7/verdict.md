**Best variant: v7 step 2 (leakage-fixed split + 6 connection-context features, supervised Hybrid at 1% FPR).** It is still research only: nothing is deployed, and the frozen v4 / UNSW v3 / Phase 4 files are unchanged (42 files re-hashed after every step).

1. **Step 1, leakage fix (CICIDS).**
   - What changed: rows de-duplicated on (feature vector, label); split by the exact feature vector instead of Flow ID.
   - Rows: 2,087,992 -> 1,703,416 unique. Only 7,465 of the 230,833 PortScan flows are distinct.
   - Seen-family recall stays 99.9-100% at ~1% FPR, so the v6 "seen" numbers were not driven by twins, except that PortScan's seen figure now rests on 7,465 unique flows.
   - Unseen at 1% FPR (supervised): PortScan 0.3% -> 9.5% and WebAttack 16.4% -> 49.0%, but Botnet 95.9% -> 15.9%. The v6 Botnet figure was not robust to the change of split and sample.
2. **Step 2, connection-context features (CICIDS)** - the main gain.
   - The features: counts over the last 100 flows of the same day of the same src IP, same dst IP, same src IP + dst port, same dst IP + src port, same src-dst pair, plus the dst-port concentration ratio. They mirror UNSW-NB15's ct_*_ltm features and need only the flow stream, so a live sensor can compute them.
   - Unseen-family recall at 1% FPR (supervised; benign test FPR 1.01-1.08%): DoS 100%, DDoS 100%, WebAttack 100% (104 rows), Botnet 96.7%, Infiltration 91.7% (36 rows, small n), PortScan 84.0%, Patator 83.7%.
   - Pooled unseen: recall 95.50%, FPR 1.04%, accuracy 98.49%, precision 93.63% (on this test mix).
   - At 5% FPR (fused): every family 95.8-100%.
   - Caveat: in CICIDS2017 most attacks come from one attacker host, so "many recent flows from the same source" is an unusually clean signal here. Attacks spread over many sources, or low-and-slow attacks, would weaken it. This is untested.
3. **Step 3, fusion with a 0.2% anomaly share.** It removes most of the recall the v6 fusion lost at 1% (step 2: Patator 67.6% with a 0.5% share -> 76.9% with 0.2%), but it never beats the supervised model alone at 1% (Patator 83.7%). The anomaly layer is worth having only at the 5% setting.
4. **Step 4, cross-dataset with header-inclusive bytes + context counts - mixed / negative.**
   - CICIDS -> UNSW, unseen:
     - Supervised AUROC rises from 0.443 (v6) to 0.864.
     - The fixed thresholds do not transfer: 95.6% recall at 70.3% FPR (1% setting).
     - With target-benign calibration, 1% of target benign gives 16.0% at 1.1% FPR, and 5% gives 14.0% at 1.2%. Both are worse than v6's 81.7% at 0.75%.
     - At the 5% setting it gives 80-81% at 4.9-5.0% FPR.
   - UNSW -> CICIDS still fails: supervised AUROC 0.20 unseen and 0.49 calibrated; 0.1-0.6% recall at 1-5% FPR.
   - Conclusion: a model trained on one of these datasets does not carry over to the other, even after feature harmonisation and a benign baseline from the target.
5. **Thesis-safe claim (CICIDS2017, within one network):** "With connection-context features and a leakage-free split, the Hybrid detects attack families never seen in training at 1% FPR: 7 of 7 families at 83.7-100% recall (pooled 95.5%). Detection does not transfer between CICIDS2017 and UNSW-NB15."
   - Do not claim zero-day detection on unknown networks.
