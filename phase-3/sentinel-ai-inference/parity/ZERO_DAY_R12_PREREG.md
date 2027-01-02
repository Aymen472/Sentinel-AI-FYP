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

## R12 design (2 Jan 2027, single run, SEEN data only, leave-one-SET-out)

| Variant | Allowed | Malware flows (bootstrap 95%) | Mean over captures | Benign FPR (95%) | Worst site | Lab steps |
|---|---|---|---|---|---|---|
| E2 (live rule) | reference | 53.41% (24.3-71.5) | 42.5% | 2.27% (1.82-2.82) | - | A1, A2c, A3, A4, A5 |
| **arm A, B=0.2% (chosen)** | yes | **77.87% (48.7-93.6)** | 68.4% | **1.41% (1.06-1.80)** | Normal-07 4.58% | A3, A4, A5 |
| arm A, B=0.5% | no | 79.33% | 72.2% | 1.63% | Normal-07 5.32% | A3, A4, A5 |
| arm A, B=1% | no | 87.43% | 78.1% | 2.18% | Normal-07 7.24% | A3, A4, A5 |
| arm B, b_v=0.05-1% (with B=0.2%) | no (FPR rule) | 80.3-81.5% | 70.8-72.1% | 1.56-2.49% | Normal-07 5.09-5.23% (live 2.66%) | A1, A2c, A3, A4, A5 |

Arm B catches all five lab steps at every b_v, but v11m's alerts lift CTU-Normal-07 above 5% (and above the live rule's
2.66%) at every b_v, so arm B fails at design and is not scored. Arm A (B=0.2%) goes to the single test; it misses lab
steps A1 and A2c, as R10 did, so it cannot meet the finish line or the live-switch condition, whatever its recall.
Final FM trained once on all SEEN data: `_r12_cache/final_fm.pkl`, SHA-256
881f4fbf717a1341745ca80b4ecb4e5e4b5b3f4f0de55bd9b86842af5fb016bf.

## Host check (2 Jan 2027, after Java conversion, before any scoring)

The R8-style host check (the README host must be the busiest private host with public traffic) failed for **231-1
CoreBot**: README host 192.168.1.115, busiest public-traffic host 192.168.1.125 (11,094 flows). The rule replaces a
failing capture by the next eligible capture in number order under the R11 selection rule; after 232-1 the rest of
the 200-249 range has no eligible capture (237 Taobao again, 238-244 and 247 TrickBot, 245 Banker, 246/248/249 Dridex),
so CoreBot is dropped without replacement. The test has 4 malware captures (BIKF, Kovter, Zbot/Gootkit, Taobao) and the
2 normals. All other captures passed (README host = busiest host). Nothing was scored before this note.

## R12 test outcome (2 Jan 2027, the unseen R11 set, scored ONCE with the frozen design)

Test: BIKF (3,642 malware flows), Kovter (28,944), Zbot/Gootkit (820), Taobao (29,880); CTU-Normal-12 (2,500 benign
flows, Linux P2P) and CTU-Normal-31 (64,948, Kali HTTPS); owner lab and home TEST halves. Arm B was not scored (failed at
design).

| Variant | Malware flows (capture bootstrap 95%) | Mean over captures (95%) | BIKF / Kovter / Zbot / Taobao | Infected hosts | Normal FPR pooled (95%) | Normal-12 / Normal-31 | Owner FPR (lab / home) | Lab steps |
|---|---|---|---|---|---|---|---|---|
| E2 (live rule) | 10.18% (0.7-13.5) | 6.4% (1.8-11.2) | 0.08 / 13.8 / 3.5 / 8.1% | 4/4 | 1.94% (1.90-2.69) | 2.69% / 1.90% | 3.84% (3.81 / 6.08) | A1, A2c, A3, A4, A5 |
| **arm A** | **97.64% (74.7-99.997)** | **91.9% (76.7-99.9)** | 69.0 / 100.0 / 99.9 / 98.8% | 4/4 | 1.60% (1.05-13.8) | **13.82%** / 1.05% | **2.19% (2.16 / 4.46)** | A1, A3, A4, A5 |

Infected hosts 4/4 under both (Wilson 95% 51-100%); arm A alerts every infected host from its first minute.

**Finish line NOT met**, for two reasons stated plainly:
1. CTU-Normal-12 (a Linux notebook running Deluge P2P) gets 13.82% false alarms under arm A (live rule 2.69%): over
   the 5% per-network limit. The pooled normal FPR (1.60%) looks fine only because Normal-31 is 26 times larger.
2. Lab step A2c (nmap connect/version scan) is missed; A1 is caught this time, A2c is not. The live-switch condition
   needs A1-A5.
So arm A is **not** switched live. On recall, arm A passes the >95% target on this unseen set (97.64% pooled; 91.9% mean
over captures, with BIKF at 69.0%), and it lowers the owner network's false alarms (3.84% to 2.19%).

Caveats: 4 malware captures only (CoreBot dropped by the host check), two of them (Kovter, Taobao) give 95% of the
malware flows; all malware captures come from the same Stratosphere lab as the training malware, so part of the gain may
be the lab, not the malware (stated as a risk before the run); every flow to or from the infected host counts as
malware, as in every round. The R11 set is now SEEN.
