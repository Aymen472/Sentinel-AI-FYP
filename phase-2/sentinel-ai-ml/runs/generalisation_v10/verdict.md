Averaging the scores of the two Hybrids (model A on v7 step-2 features, model B on v9 d destination features) gives the most balanced unseen-family detector so far on CICIDS2017. At 1% benign FPR, each family held out of training:

- **Fused (mean):** PortScan 96.9% (95.5-95.7% when the attack is spread over 10 or per-flow sources), Botnet 96.9% (99.6-100%), Patator 79.3% (77.8-78.9%), DoS / DDoS / WebAttack 100%, Infiltration 91.7% (36 rows). Pooled unseen recall 98.2% (97.8% multi-source) at about 1.0% FPR.
- **A alone** loses PortScan under source spreading (97.9% -> 80.8% with a new source per flow) and is weakest on Patator (63.0%). **B alone** is the most robust to source spreading but weaker on Botnet (77.6%). The fusion keeps most of each model's strength; max-percentile fusion is close but worse on Patator (70.7%).
- At 5% FPR every family is at 98.3-100% for the fused model, in every source setting.

**Variance across splits (an honest limitation):** on this split, model A (the v7 step-2 feature set) reaches 97.9% on unseen PortScan, while the same feature set on v7's own split gave 84.0%; Patator ranges from 63% to 99% across v7/v9/v10 splits for similar models. Single-split results for the smaller families therefore carry several points of uncertainty, and repeating the study over several split salts would be needed before quoting one number as final.

Other caveats are unchanged: CICIDS2017 attacks target few hosts, so destination features may partly learn the victim host; the anomaly layer was not used in v10; everything is research only and the frozen production models were re-hashed unchanged.
