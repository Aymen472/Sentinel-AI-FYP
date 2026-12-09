**Experiment 1 (multi-source).** The v7 step-2 model keeps DoS, DDoS and WebAttack at about 100% unseen recall at 1% FPR when attack flows are spread over 10, 100, 1000 or per-flow fake source IPs; Botnet (96.7% -> 99.0-99.7%) and Infiltration (91.7% -> 94.4%) rise slightly. Two families depend on the single-attacker signal: Patator falls from 83.7% to about 70%, and PortScan from 84.0% to 16.6-44.0%. At the 5% fused setting PortScan stays at 89.3-94.9% and all other families at 99.8-100%. Benign FPR is unchanged (about 1.04%). Conclusion: the step-2 PortScan figure is not robust to distributed scanning; v9 tests destination-side context features to address this.

**Experiment 2 (joint CICIDS2017 + UNSW-NB15, 17 common features).** With one shared threshold the per-dataset FPR was very uneven (about 0.03% on CICIDS, 2% on UNSW), which made CICIDS recall fall and UNSW recall rise for reasons unrelated to learning; those numbers are kept but are not a fair comparison. With a separate threshold per dataset (step 8, same trained models), at about 1% FPR on each dataset:
- UNSW-NB15 unseen families, pooled: joint 69.3% vs single-dataset 65.8% (Generic 33.8% vs 26.0%, Exploits 92.8% vs 88.6%).
- CICIDS2017 unseen families, pooled: joint 98.0% vs single-dataset 98.5% (Botnet 95.5% vs 90.6%, but Patator 69.4% vs 82.9% and Infiltration 63.9% vs 86.1%, the latter on 36 rows).
- DoS held out of BOTH datasets: 98.4% (CICIDS) and 96.6% (UNSW) at 1%; 100% / 100% at 5%.
- At 5% FPR with the anomaly layer every setting reaches 98.4-99.9% pooled.

So one joint model can serve both networks at an equal false-alarm budget with a small gain on UNSW and a small loss on CICIDS; it needs each site's own normal traffic to set the threshold. It does not remove the cross-dataset limitation: a CICIDS-only model thresholded on CICIDS normal traffic flags 46.2% of UNSW normal traffic, so a new network still needs local normal-traffic calibration.

All runs are research only; the deployed v4 / UNSW v3 / Phase 4 models were re-hashed unchanged after every run.
