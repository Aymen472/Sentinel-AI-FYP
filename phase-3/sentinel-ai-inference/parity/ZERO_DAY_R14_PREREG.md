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
