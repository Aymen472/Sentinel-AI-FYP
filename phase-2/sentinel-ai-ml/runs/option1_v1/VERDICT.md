## Verdict (honest, written after reading the numbers)

**No Option 1 configuration is deployable. v4 stays the frozen production model with its documented limits. Nothing here changes Phase 2-7 numbers.**

1. **Robust features (step 1) - negative result, informative.**
   - Measured on benign traffic only, almost every packet-size feature shifts by KS 0.26-0.42 between the original and the corrected CICFlowMeter on the *same* 2017 flows.
   - Protocol, Down/Up ratio and minimum packet lengths are extractor-stable, but shift by 0.43-0.65 between the 2017 and 2018 networks.
   - The pre-declared rule therefore kept only 10 features, mostly flags and zero-payload indicators. That set cannot separate attacks:
     - 2017 LODO recall: 0-62%.
     - 2018 held-out days: 0.2-75% recall at 0-10% FPR.
     - External captures: 0-31% recall at 25-50% FPR.
   - The relaxed 38-feature variant is even more conservative: about 0% recall externally.
   - So "pick extractor-stable features" alone does not solve cross-dataset transfer for CICFlowMeter data.
2. **Balanced 2017+2018 training (step 2) helps on 2017 but not on 2018.**
   - The all-72 balanced ablation is the strongest internal result so far on held-out 2017 attack days. Recall / FPR:

     | Held-out 2017 day | all-72 balanced | v5 | 2017+2018 unbalanced (B1) |
     |---|---:|---:|---:|
     | Wednesday | 98.3% / 7.7% | 49.9% | 72.5% |
     | Thursday | 98.4% / 7.3% | 51.7% | 0.3% |
     | Friday | 99.7% / 6.7% | 29.6% | 62.2% |

   - But Tuesday (Patator) stays at 2.3%, and Monday FPR is 12.1%. Precision at 1% prevalence is only 11-13%.
   - On held-out 2018 days the same model fails: FPR 31-100%.
   - With pooled-reference normalisation the model confuses "2018 network" with "attack", so training on both years does not yet give year-invariance.
3. **Pre-registered external test (step 3, scored once) - not solved.**
   - The all-72 balanced model detects 58-99.99% of unseen reflection DDoS: Portmap 96.4%, DNS 99.8%, LDAP 99.99%, NTP 98.6%, SSDP 58.1%.
   - But it flags 24-37% of the few benign rows. Precision at 1% prevalence is 2-4%.
   - The earlier unbalanced 2017+2018 model with per-capture normalisation (B3: Portmap 86.5% / 9.0%) remains the best external result.
   - The baselines are no better:
     - stored v5: 1-67% recall at 34-59% FPR;
     - frozen v4: 0.03-3% recall at 18-49% FPR.
4. **Site adaptation (step 4) - unstable.**
   - Refitting the normaliser and thresholds on 1% / 5% of a capture's benign rows (no attack labels) sometimes rescues detection:
     - 2017 Wednesday (strict-10): 8.5% -> 84%;
     - Portmap (relaxed-38): 0% -> 99.7% at 2.8% FPR;
     - DNS (relaxed-38): 0% -> 94.6% at 3.4% FPR.
   - But it is not monotonic in the calibration size, and it often collapses recall: all-72 on NTP 98.6% -> 2%.
   - The CICDDoS2019 files contain only hundreds to a few thousand benign rows, so calibration sets are tiny and FPR estimates are wide (Wilson intervals in the tables below).
   - Adaptation is a promising deployment procedure (a short benign baseline per site), but it is not a validated one.
5. **Thesis-safe claim:** "A pre-registered cross-dataset study (CICIDS2017 + CSE-CIC-IDS2018 -> five CICDDoS2019 captures) shows that the extractor/network shift cannot be removed by feature selection alone. Balanced multi-dataset training raises unseen-attack recall (2017 LODO Wed/Thu/Fri 98-99.7%; external reflection DDoS 58-100%), but at false-positive rates (7-37%) that are not operationally usable. A short site-specific benign calibration is the most promising lever, but it is unstable with tiny calibration sets."

Caveats:
- The FPRs on CICDDoS2019 are measured on few benign rows: 755-14,271 per capture, see the external table.
- The 2018 rows are a stratified sample.
- The step-1 KS statistics used benign rows of 2018 days that are later held out (benign only, no attack labels).
- The relaxed-38 variant was declared after seeing those benign statistics, but before any training.
- SSDP was scored after the other captures because of its download, with identical frozen code.
