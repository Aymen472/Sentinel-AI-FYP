# Zero-day round R13: pre-registration

Written and pushed on 2 Jan 2027, before any R13 capture is chosen, downloaded, converted or scored. R13 was started on
the coordinator's brief after the R12 result, under the owner's standing wish from 1 Jan 2027, quoted below.

> "zero day wala kam b karna hamara target yad ha na 95% sa zada accuracy or 5 sa kam fpr so keep going"
> "listen keep going dont stop and be quick"

## Why R13

In R12, arm A (the R8/R10 flow model, FM, inside the live rule) caught 97.64% of unseen malware flows. It failed the
finish line for two reasons.

1. CTU-Normal-12, a Linux P2P/torrent host, had 13.82% false alarms.
2. Lab step A2c was missed. This step is the nmap connect and version scan, `-Pn -sT -sV`.

R13 makes two changes, and nothing else.

- **P2P normal traffic in training.** The whole R11 set is now seen, because R12 scored it. It is added to FM training
  as a set of its own, `ctu_r11`. That brings in the P2P host CTU-Normal-12, CTU-Normal-31, and the 4 malware captures.
  CoreBot stays out (host check). CTU-Normal-12 is used for design and training only, never for the test.
- **A small scan rule (SCAN).** A source host that opens flows to at least K distinct destination ports on one
  destination IP within 60 s is flagged. So are all of its flows to that destination in that window. SCAN is a
  base-alert part, like beacon v2.

## Variants

Seen sets: the R12 seen sets plus `ctu_r11`, the owner TRAIN halves, and the extra benign samples. Folds are
leave-one-SET-out, as in R12.

- **E2 (live rule, reference).** v11m (1%) | beacon v2, with E2 escalation. Unchanged.
- **R13 arm.**
  - base = FM(B) | beacon v2 | SCAN(K)
  - low = FM(20%) | beacon v2 low
  - E2 escalation: k=20 base alerts in 30 min, share ≥ 30%, 2 h hold
  - Grid: B from {0.2, 0.5, 1}%, K from {10, 20, 50}

FM uses the same model settings as R8/R10/R12: XGBoost with 400 trees, depth 6, learning rate 0.1, subsample 0.8,
colsample 0.8 and seed 20261229. It uses CAP 30,000 flows per capture and the same 77 Java features. The FM budget is
calibrated per site on the first 25% of each normal capture. A site with no normal capture of its own uses the median
threshold.

## Design rule (seen data only, one run, no amendment)

A (B, K) is **allowed** only if both conditions hold.

1. Every held-out benign site is below 5% FPR, or at or below E2 on that site. This is the R10/R12 rule.
2. All five lab steps A1, A2c, A3, A4 and A5 are caught. This uses the owner-fold FM and the lab 21 Dec TRAIN-half
   calibration.

Among allowed pairs, the one with the highest pooled held-out malware recall wins. Ties go to the lower pooled benign
FPR, then the larger K (the stricter scan rule). If nothing is allowed, R13 fails at design and the test set stays
unscored.

**Reporting.** Per-network FPR is reported for every held-out benign site, not only the pooled figure. There is one
extra diagnostic on CTU-Normal-12 only, which does not count towards the choice. The model is trained without
CTU-Normal-12 and then with its first half, and FPR is reported on its second half. This shows how much seeing this P2P
host helps later traffic from the same host. It is optimistic, and it is not evidence for unseen P2P networks.

The final FM is trained once on all seen data. Its SHA-256 is recorded in the design commit, and the test checks it.

## Unseen test set (chosen by the fixed rules below, recorded and pushed before any download)

**Malware, from a source other than Stratosphere.** The source is malware-traffic-analysis.net (Brad Duncan, Unit 42).
This is a different lab and a different network from the CTU/Stratosphere captures used in training.

- Go through the 2025 posts in date order from 1 Jan 2025.
- Take the first **6** that are a single Windows-host infection.
  - The post names exactly one victim IP address.
  - It offers exactly one traffic pcap for that infection.
- Skip these posts:
  - "scans and probes" posts and "data dump" posts
  - Android, Linux, Mirai and macOS posts
  - phishing-only posts
  - posts with two or more pcaps or victims
- Label: every flow to or from the victim IP counts as malware, the same convention as every earlier round.
- Only the traffic pcap zip is downloaded, never the malware-sample zips. The zip is opened with 7-Zip using the
  password given on the site, and nothing inside it is run.

**Normal.** No unseen normal capture with payload is available from a new source without registration.

- The CIC/UNB downloads, such as ISCX VPN-nonVPN with its torrent traffic, now sit behind a form that needs personal
  details, which I must not fill in.
- The unused Stratosphere normal captures (CTU-Normal-8-1, 8-2, 9 and 13) are each under 1 MB, a few minutes of one
  website.

So the normal networks in the test are the ones below. It therefore contains **no unseen P2P normal**, and R13 cannot
show that the P2P training addition helps on new P2P networks. This limit is stated before the run.

1. **Owner lab and home TEST halves.** They are never trained on, but they have been scored in earlier rounds.
2. **Two CSE-CIC-IDS2018 workstation hosts from Wednesday-14-02-2018.** They are fetched from the public AWS bucket. The
   rule takes the first 2 members of `pcap.zip`, in central-directory order, whose IP is in 172.31.64.0/20 and is not
   172.31.69.25, 172.31.70.4 or 172.31.0.2, and whose compressed size is 30-200 MB.
   - All their flows are benign. Any flow touching the day's attacker 18.221.219.4 or the target 172.31.70.4 is left
     out.
   - This is the same UNB/AWS lab as the CSE-2018 Friday-02-03 benign samples in training, but a different day and
     different hosts. It counts as a **partly seen lab**.

**Checks before scoring, with the replacement rule.**

- SHA-256 is recorded after download.
- Truncation is checked with `capinfos`, and a capture cut short is not used.
- Payload check: the share of flows with non-zero payload must be at least 0.5.
- Host check: the victim must be the busiest private host with public traffic. Any host the post names as a domain
  controller is ignored.
- A failing malware capture is replaced by the next eligible post in date order. A failing CSE host is replaced by the
  next eligible member. Every replacement is written here before scoring.

## Single test, finish line, stop rule

The frozen R13 arm and E2 are scored **once** on the set above.

**Reported figures.**

- Pooled malware-flow recall and the mean over captures, each with a capture-bootstrap 95% range.
- Per-capture recall.
- Infected hosts caught, with a Wilson range.
- FPR for **each** normal network separately: each CSE host, owner lab, and owner home.
- The pooled owner FPR.
- Lab steps A1-A5.

**Finish line.** All of the conditions below must hold. Only then may the R13 arm be proposed to the owner for the live
rule. The live decider is never changed without the owner's yes.

- Pooled malware recall above 95%.
- **Every** normal network in the test below 5% FPR.
- Pooled owner FPR below 5%.
- A1-A5 all caught.

**Stop rule.** If the finish line is missed, report it honestly and stop. There is no R14 without the owner's decision.

**Risk stated in advance.** MTA infections are short, often under an hour. Much of a victim's traffic is ordinary
Windows traffic, and it is still labelled malware. The FM was trained only on Stratosphere malware. Recall may therefore
drop well below R12's 97.6%, which came from the same lab as training.
