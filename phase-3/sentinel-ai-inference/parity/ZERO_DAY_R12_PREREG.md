# Zero-day R12 pre-registration: multi-family flow model in the live rule (arm A) and with v11m kept at a lower budget (arm B)

Written 2 Jan 2027, before any R12 design run or scoring. Committed and pushed before anything in the test set is
converted or scored. Ledger: `ZERO_DAY_ROUNDS.md` (R12 row). No amendment after this commit.

## Why

R10 (flow model FM in place of v11m inside the live rule) was the only round that beat the live rule on an unseen set:
25.4% vs 0.06% malware flows on the R8 set, normal FPR 1.73% vs 2.26%, owner 2.52% vs 3.84%, but it missed lab steps
A1 (nmap SYN scan) and A2c (nmap connect/version scan), which v11m catches. 25.4% is far from the >95% target; R12
is not expected to reach the target, and the report will say so.

## Seen and unseen

- SEEN from now on (training and design only): R2b, R3, R4 (323 Trickster excluded, invalid label), R5, R6 and **the R8
  set** (Sennoma, Emotet, WannaCry, Razy, CTU-Normal-22/32, scored once in R10), the owner lab 21 Dec and home 23 Dec
  TRAIN halves, CSE-2018 non-C2 hosts and CICIDS2017 Monday (benign samples, as R8).
- UNSEEN, the single test: **the R11 set** (ZERO_DAY_R11_PREREG.md), downloaded 2 Jan 2027, SHA-256 in
  `ctu_r11_sha256.json` (4289dbc), never converted, parsed or scored (R11 failed at design): Stratosphere 217-1 BIKF,
  219-1 Kovter, 224-1 Zbot/Gootkit, 231-1 CoreBot, 232-1 Taobao (infected hosts from the READMEs) and CTU-Normal-12 and
  CTU-Normal-31; plus the owner lab and home TEST halves as every round. No family in it is in the training data.

## The two arms (the live rule E2 = v11m | beacon v2 with E2 escalation is the reference)

- FM: the R8/R10 recipe unchanged (77 Java features without addresses or ports, XGBoost 400 trees, depth 6, learning
  rate 0.1, subsample 0.8, colsample 0.8, seed 20261229, at most 30,000 flows per capture, equal capture weights, both
  classes the same total weight), trained on all SEEN data above. Per-site thresholds as R10 (each normal's first 25%;
  malware captures the median of their set's normal thresholds; owner the higher of its lab and home TRAIN-half
  thresholds).
- **Arm A (R10 design, more training data):** base = FM(B) | beacon v2; low = FM(20%) | beacon v2 low; same E2
  escalation (k=20 base alerts in 30 min, share >= 30%, 2 h hold), per site. B from {0.2%, 0.5%, 1%} (the R10 grid).
- **Arm B (arm A plus v11m at a lower budget, a threshold change of an existing part):** base = FM(B_A) | v11m(b_v) |
  beacon v2; low = FM(20%) | v11m(20%) | beacon v2 low; same escalation. B_A = arm A's chosen B. b_v from {0.05%,
  0.1%, 0.2%, 0.5%, 1%} (1% = the live v11m budget), v11m thresholds per site as the live rule.

## Design (`zero_day_r12_table.py design`, SEEN data only, one run, no amendment)

- Leave-one-SET-out folds: R2b, R3, R4, R5, R6, R8, owner. FM retrained per fold without the held-out set, scored on it.
- Allowed setting (each arm): every held-out benign site under 5% flow FPR, or not above the live rule where the live
  rule is already at or over 5% (the R8 rule). Arm B also needs lab steps A1, A2c, A3, A4, A5 all caught on the owner's
  lab 21 Dec attack flows (seen; owner-fold FM, owner TRAIN-half thresholds). Arm A's lab steps are reported, not
  required, so that the lab cost of arm A stays visible.
- Chosen: highest pooled held-out malware-flow recall (tie: lower pooled benign FPR). Capture-clustered bootstrap 95%
  ranges (2000 resamples). Arm A is chosen first, then arm B with B_A fixed.
- If an arm has no allowed setting, that arm fails at design and is not scored on the test set. The final FM is trained
  once on all SEEN data, its SHA-256 written in the design JSON, and frozen.

## Single scoring on the unseen set

Java CICFlowMeter 1200m heap (untruncated check already done), v11 and beacon v2 scores, then one scoring with the
frozen settings. Variants: E2 (live rule), arm A, arm B (each only if allowed at design). Reported per variant:
malware-flow recall pooled and mean over captures with capture-bootstrap 95% ranges and per capture; infected hosts
caught (Wilson 95%); normal-capture FPR with range; owner FPR (lab + home TEST halves, each); lab steps A1-A5.

**Finish line (the owner's target):** unseen malware-flow recall > 95%, normal FPR < 5%, owner FPR < 5%, A1-A5 caught.
The target is claimed only if the unseen numbers meet it. Live switch only if an arm beats the live rule on this unseen
set and on the owner network, catches A1-A5, and the owner has seen the results first.

## Stop rule

If R12 misses the finish line, the result is reported as it is and no R13 starts without a new decision by the owner.

## Risks stated now

- The unseen set has adware/PUA families (Taobao, BIKF), which earlier rounds hardly saw (R5: 1.4%).
- FM can learn the Stratosphere lab rather than the malware; the held-out-set folds and the owner network are the guard.
- Memory: the laptop often has under 1 GB free. The design keeps only the training samples and one held-out set in
  memory; results do not depend on this.
