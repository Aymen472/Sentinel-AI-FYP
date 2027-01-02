# Zero-day round R14: pre-registration (round 14 of R1-R14)

Written and pushed on 2 Jan 2027, before any R14 run or download. The unseen R13 captures (downloaded in R13, never
converted or scored) are still untouched. R14 was started on the coordinator's choice of the owner's option 2 after R13
failed at design, under the owner's standing wish ("listen keep going dont stop and be quick", 1 Jan 2027).

## Idea

R14 keeps the **R12 model** (arm A's frozen flow model, FM, `_r12_cache/final_fm.pkl`, SHA-256
881f4fbf717a1341745ca80b4ecb4e5e4b5b3f4f0de55bd9b86842af5fb016bf; not retrained). It gives **each network its own FM
thresholds, learned from the first L minutes of that network's own traffic**. Until now the FM thresholds were learned
from the first 25% of each normal capture.

- **Learning window.** L is 30 or 60 min, from the network's first flow. Every flow in the window is used and no label
  is read. If an attack is already running then, it is learned as normal.
- **Thresholds.** The FM base threshold is the (1 - B) quantile of the FM scores in the window, and the FM low
  threshold is the 80% quantile.
- **Unchanged parts.** The R12 arm A rule is otherwise the same:
  - base = FM(B) | beacon v2
  - low = FM(20%) | beacon v2 low
  - E2 escalation: k=20 base alerts in 30 min, share ≥ 30%, 2 h hold
  - beacon v2 keeps its own calibration
- **Grid.** B is 0.2, 0.5 or 1%, and L is 30 or 60 min. That makes 6 variants.

**The learning part is left OUT of every FPR figure.** FPR is measured only on the traffic after the window. A network
with less than 30 min of traffic after the window **cannot be assessed**. It is listed by name, never silently
dropped. CTU-Normal-12 is 22 min long, so it is not assessable at either L. This is known before the run: R14 says
nothing about it.

For the owner networks, the learning window is the first L min of the TRAIN half, or the whole TRAIN half if shorter
(home 23 Dec has only 0.24 h). FPR is measured on the TEST half, as in every round.

**A network that has no normal traffic of its own** (a malware capture) is scored two ways.

1. **Primary: threshold from the normals.** The median of the learned thresholds of the normal networks in the same
   set is used, the same rule as R12.
2. **Learned while infected.** The capture learns its thresholds from its own first L min, while the malware is already
   running, and recall is measured after the window. This is the "malware present while it learns" case, measured
   wherever the capture is long enough. It is reported beside the primary figure and never mixed with it.

**Lab steps A1-A5.** These use the 21 Dec lab with the R12 owner-fold FM (`_r12_cache/owner_fold_fm.pkl`).
Thresholds are learned from the lab's first L min of **all** traffic. Attacks start 19 min after the capture begins,
so part of the attack traffic falls inside the window: that case is measured, not avoided.

## Design (seen data only, one run, no amendment)

- **Folds.** The R12 leave-one-SET-out fold scores are reused (`_r12_cache/fold_p_*.npy`, R2b, R3, R4, R5, R6, R8 and
  owner). The R11 set is scored with the R12 final FM, which never saw it, so it is held out too.
- **Allowed.** A variant is allowed if **every assessable held-out benign network is at or below 5% FPR** after
  learning, the same limit as the target. There is no "at or below E2" exception in R14.
- **Choice.** Among allowed variants, the highest pooled held-out malware recall wins, using the primary scoring.
  Ties go to the lower pooled benign FPR, then the larger L.
- **If nothing is allowed,** R14 fails at design and the test set stays unscored.
- **Lab steps** A1-A5 are reported and do not decide the choice. The R12 FM is known to miss A2c, so A1-A5 is
  reported, not required.

## Single test

The test set has two parts.

**The R13 set, converted and scored here for the first time.**
- Malware, Stratosphere: 162-2 Upatre, 169-2 Miuref, 189-2 Vawtrak, 198-1 Allaple, 67-3 Cridex. The README hosts are
  listed in `ZERO_DAY_R13_PREREG.md`. Cridex is marked "related family" (Dridex is in training).
- Normal: CSE-CIC-IDS2018 Wednesday-14-02 workstations 172.31.64.111 and 172.31.64.115.

**A fresh, difficult normal network, as asked.** It is from the Stratosphere IoT-23 benign captures, never used in any
round. It is not torrent traffic: no unused torrent capture with full pcaps exists. CIC/UNB's sits behind a
registration form, and CTU-Normal-12 is the design's failure case, so it is excluded.
- `normal_iot_echo`: CTU-Honeypot-Capture-5-1, Amazon Echo Dot, 192.168.2.3, `2018-09-21-capture.pcap`, 364 MB,
  about 5 h.
- `normal_iot_hue`: CTU-Honeypot-Capture-4-1, Philips Hue bridge, 192.168.1.132,
  `2018-10-25-14-06-32-192.168.1.132.pcap.xz`, 0.4 MB compressed, 21 k packets over 22 h. It is unpacked with
  Python's lzma and nothing is run.

**Checks before scoring**, the same as R13.
- SHA-256 is recorded after download.
- Truncation: the captured length must equal the original length.
- Payload share must be at least 0.5 for malware captures. For the IoT normals the payload share is only reported,
  because IoT devices send many empty keep-alive flows.
- Host check: the README host must be the busiest private host with public traffic.
- A failing malware capture has no replacement left under the R13 rule. A failing normal is dropped and stated.

**Reported for both the chosen variant and E2 (the live rule)**, once.
- Pooled malware recall, primary scoring, with a capture-bootstrap 95% range.
- The mean over captures with a 95% range, and recall per capture.
- The learned-while-infected recall.
- Infected hosts caught, with a Wilson range.
- **FPR for each normal network separately**, after learning, each with a bootstrap 95% range over 30-minute blocks.
  The networks are the two CSE hosts, the Echo, the Hue, owner lab and owner home.
- The pooled owner FPR.
- A1-A5.
- The round count (R14 of R1-R14) is written beside every result.

## Finish line and stop rule

**Target:** pooled malware recall above 95% **and** every assessable normal network at or below 5% FPR after learning.
Switching the live rule also needs A1-A5 and the owner's yes. That switch cannot come from R14, because the R12 FM
misses A2c.

**Stop rule:** if the target is missed, report honestly and stop. There is **no R15**.

**Risks stated in advance.**
- The malware captures have no normal traffic of their own, so the primary scoring borrows the normals' thresholds,
  as in R12.
- The learned-while-infected figure is expected to be much lower.
- The Hue capture is very sparse, so its FPR range will be wide.

## R14 design outcome (2 Jan 2027, single run, SEEN data only), round 14 of R1-R14

| Variant | Allowed | Held-out malware flows (95%) | Mean over captures | Learned while infected | Benign FPR after learning | Worst assessable network | Lab steps |
|---|---|---|---|---|---|---|---|
| E2 (live rule) | reference | 51.20% | - | - | - | - | A1, A2c, A3, A4, A5 |
| L30, B=0.2% | yes | 79.08% (53.1-94.1) | 71.6% | 41.3% | 1.39% | CTU-Normal-26 2.43% | A3, A4, A5 |
| L30, B=0.5% | yes | 80.32% (54.7-95.1) | 74.7% | 42.0% | 1.78% | CTU-Normal-26 2.43% | A3, A4, A5 |
| **L30, B=1% (chosen)** | yes | **88.12% (69.2-97.9)** | 79.7% | 42.3% | **2.16%** | CTU-Normal-22 2.72% | A3, A4, A5 |
| L60, B=0.2% | yes | 78.74% | 71.0% | 41.6% | 1.58% | CTU-Normal-26 2.47% | A3, A4, A5 |
| L60, B=0.5% | yes | 80.10% | 74.0% | 41.6% | 1.78% | CTU-Normal-26 2.49% | A3, A4, A5 |
| L60, B=1% | yes | 87.05% | 78.2% | 42.4% | 2.14% | CTU-Normal-30 2.71% | A3, A4, A5 |

**This must be read with its big caveat.** All six variants are "allowed" partly because the hard networks are
**not assessable**: they have less than 30 min of traffic after the learning window.

- At L=30 the 5 networks not assessable are CTU-Normal-12, CTU-Normal-28, CTU-Normal-07, CTU-Normal-21 and owner
  home.
- At L=60 there are 10 such networks, lab 21 Dec among them.
- CTU-Normal-07 and CTU-Normal-12 are exactly the networks where R12 and R13 failed. **R14's design says nothing about
  them.**

On the networks that can be assessed, learned per-network thresholds keep every network at or below 2.72%.

**Learned while infected.** When a malware capture learns its own thresholds while infected, recall falls to about 42%.
That is the cost of learning on traffic that already holds malware.

**Lab.** A1 and A2c are still missed (the R12 FM).

The chosen variant is L30, B=1%. The test set is still unscored.

## Payload check (2 Jan 2027, after Java conversion, before any scoring)

Two captures fall below the pre-registered payload share of 0.5 for malware.

| Capture | Flows | Share with payload |
|---|---|---|
| 162-2 Upatre | 147,119 | 0.010 |
| 189-2 Vawtrak | 785,990 | 0.060 |

Both files are complete: the byte size equals the server's, and none of the first 20 k packets is truncated. Their flows
are mostly empty connection attempts. By the rule they are **dropped**, and no replacement is left under the R13
selection rule.

The other captures pass, with these payload shares:

| Capture | Share with payload |
|---|---|
| Miuref | 0.735 |
| Allaple | 0.575 |
| Cridex | 0.637 |
| CSE 172.31.64.111 | 0.815 |
| CSE 172.31.64.115 | 0.825 |
| IoT Echo | 0.769 |
| IoT Hue | 0.664 |

The test is therefore **3 malware captures** (Miuref, Allaple, Cridex, the last a related family) and **4 normal
networks**, plus the owner halves. Nothing was scored before this note.

## R14 test outcome (2 Jan 2027, scored ONCE with the frozen design L30 B=1%), round 14 of R1-R14: TARGET NOT MET

| Rule | Malware flows (capture bootstrap 95%) | Mean over captures | Miuref / Allaple / Cridex | Infected hosts (Wilson 95%) | Learned while infected |
|---|---|---|---|---|---|
| E2 (live rule) | 5.56% (2.1-12.2) | 6.5% | 5.3 / 12.2 / 2.1% | 3/3 (44-100%) | - |
| **R14** | **6.20% (0.2-19.0)** | 8.1% | 5.0 / 19.0 / 0.2% | 3/3 (44-100%) | 4.05% |

FPR is measured after the 30-min learning window, with a 95% range over 30-min blocks.

| Network | E2 (live rule) | R14 |
|---|---|---|
| CSE 172.31.64.111 | 2.32% (1.5-3.5) | 1.87% (1.4-2.5) |
| CSE 172.31.64.115 | 6.39% (3.1-11.9) | 2.80% (1.5-4.5) |
| IoT Echo Dot | 1.91% (1.0-2.8) | 1.03% (0.6-1.6) |
| IoT Hue bridge | 27.91% (26.9-28.9) | **27.63%** (26.7-28.6) |
| Owner lab (TEST half) | 3.81% | 2.68% |
| Owner home (TEST half, 740 flows, one block) | 6.08% | **9.73%** |
| Owner pooled | 3.84% | 2.78% |

**Lab steps:** E2 catches A1, A2c, A3, A4 and A5. R14 catches A1, A3, A4 and A5, and misses A2c.

The target is missed by a wide margin on both halves.

**1. Recall is far below target.** It is 6.2% against the 95% needed: only a little above the live rule's 5.6%, and far
below R14's own held-out design estimate of 88.1%.
- The three malware captures (Miuref, Allaple, Cridex; 2014-2016) behave unlike the training malware. The gain R12 saw
  (97.6%) did not carry over to these families. So the flow model's strong R12 number came from families like the
  training ones.
- When a capture learns its thresholds while already infected, recall is 4.05%.

**2. Two networks are over 5% false alarms.**
- The IoT Hue bridge is at 27.6%. The live rule is just as bad there (27.9%), so learning the threshold did not fix it.
  The Hue makes many small, regular connections.
- Owner home is at 9.7%, on only 740 flows.
- Learned thresholds did lower FPR on the other 4 networks: CSE .115 went from 6.39% to 2.80%.

Per the stop rule this is the last round. There is **no R15**. The live rule is unchanged. The R14 set is now SEEN.
