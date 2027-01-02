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

## Amendment A (2 Jan 2027, before any test capture is downloaded; nothing converted or scored)

**Malware source changed back to Stratosphere, because the non-Stratosphere source cannot be used.** On
malware-traffic-analysis.net the 2024 and 2025 posts have two problems.

- **No victim named.** None of the first 9 eligible 2025 posts names a victim IP.
- **Password only as a picture.** The zip password follows a "new password scheme" shown only as a picture on the
  about page. That is a deliberate anti-automation step, and I will not work around it.

No other non-Stratosphere malware source with full pcaps is reachable without registration. So R13 uses the preferred
source's fallback, stated in the brief: **unused Stratosphere malware captures, with the R11 rule moved to the range
just before R11**.

- Range: CTU-Malware-Capture-Botnet-150 to 199, in number order, taking the first **6** eligible captures.
- One main pcap of 15-600 MB.
- A named family. It must not be used in any earlier round, nor earlier in this list. The families added since the R11
  list are BIKF, Kovter, Zbot/Gootkit, CoreBot and Taobao.
- The capture's Zeek `ssl.log` must be at least 100 KB.
- The infected host is the one named in the README.
- The same checks and replacement rule apply: the next eligible capture in number order, continuing to 149 and below
  if needed.

This weakens the test. All the malware then comes from the same lab as the training malware, the R12 risk. This is
stated before the run.

**CSE-2018 normal hosts, rule made exact.**

- Member names have no `.pcap` suffix.
- The 14 CSE-2018 Friday-02-03 hosts that gave training samples are also excluded. Those are the IPs in
  `data/cse2018_bot_pcap`: 172.31.66.25, 172.31.68.19, and 172.31.69.6, .8, .9, .10, .12, .13, .14, .17, .23, .26,
  .29 and .30.

Applied to the central directory of `Wednesday-14-02-2018/pcap.zip`, read on 2 Jan 2027 (39.9 GB, 449 members), the
rule selects two hosts.

- `pcap/capDESKTOP-AN3U28N-172.31.64.111`: 113 MB compressed.
- `pcap/capDESKTOP-AN3U28N-172.31.64.115`: 79 MB compressed.

**Stratosphere selection result** (2 Jan 2027, index, directory, README and Zeek `bro/` listing pages only; no traffic
file opened). Applying the amended rule from 150 to 199, then 149 downwards, gives only **5 eligible captures**.

| Key | Capture | pcap | Size | Infected host (README) | ssl.log |
|---|---|---|---|---|---|
| mal_162_upatre | 162-2 Upatre | 2016-05-29_capture-win5.pcap | 53 MB | 10.0.2.105 | 330 KB |
| mal_169_miuref | 169-2 Miuref | 2016-09-02_win3.pcap | 247 MB | 192.168.1.113 | 493 KB |
| mal_189_vawtrak | 189-2 Vawtrak | 2017-06-07_win17.pcap | 399 MB | 192.168.1.127 | 6.5 MB |
| mal_198_allaple | 198-1 Worm.Allaple | 2016-11-4_win11.pcap | 384 MB | 192.168.1.121 | 134 KB |
| mal_67_cridex | 67-3 Cridex | 2014-06-30_capture-win14.pcap | 242 MB | 10.0.2.28 | 2.9 MB |

**Captures passed over, by the rule:**

- **Too small or too large:** 150, 164, 167, 174, 189-1 and 199-1.
- **Unnamed, a category or a heuristic label:** 159, 177 (Amonetize.heur), 178, 186, 193 (Toolbar), 195 and 83-x.
- **Family already used:** 153 (Dridex), 165 (Zeus), the Zbot 25-x captures, and 112 (HTbot).
- **ssl.log under 100 KB:** 169-1, 184, 187-1, 188-x, 194-1 (96 KB) and 61-1 (99 KB).
- **README names no host:** 141-x and 140-x (Bunitu), 142-1 (Shifu) and 145.
- **Excluded outright:** CTU-13.

Replacements, if one of the five fails a check, are limited to what the rule still allows, and that is nothing. The
malware part of the test is therefore **5 captures at most**. Cridex is an older name in the Dridex lineage, and Dridex
is in training, so its result is marked "related family".

## R13 design outcome (2 Jan 2027, single run, SEEN data only): FAILED, test set NOT scored

| Variant | Allowed | Held-out malware flows (bootstrap 95%) | Mean over captures | Pooled benign FPR | Worst benign site | Lab steps |
|---|---|---|---|---|---|---|
| E2 (live rule) | reference | 51.20% (22.0-68.5) | 37.9% | 2.24% | - | A1, A2c, A3, A4, A5 |
| B=0.2%, K=10/20/50 | no | 79.8% (54.2-94.6) | 73.5% | 3.06 / 2.22 / 1.62% | CTU-Normal-07 16.50% (E2 2.66%) | A3, A4, A5 |
| B=0.5%, K=10/20/50 | no | 82.2% (58.5-96.1) | 77.4% | 3.34 / 2.57 / 1.92% | CTU-Normal-07 17.09% | A3, A4, A5 |
| B=1%, K=10/20/50 | no | 89.8% (73.6-98.0) | 82.6% | 3.76 / 3.05 / 2.46% | CTU-Normal-12 17.39% | A3, A4, A5 |

No (B, K) pair is allowed. Every pair fails both conditions.

**1. The false-alarm rule fails.** CTU-Normal-07 reaches 16.5-17.1% and CTU-Normal-12 13.8-17.4% when each is held
out. With the R11 set in training, the flow model now flags CTU-Normal-07 far more than in R12 (R12: 4.58%).
Adding a second P2P-like capture did not fix the held-out CTU-Normal-12 either. Both numbers are the same for every K,
so the scan rule is not the cause. At K=50 the scan rule lowers other sites slightly, because it changes escalation.

**2. A1 and A2c are not caught.** This is not a code fault, and I checked it after the run.
- The 21 Dec lab capture holds only 6 attack flows on 4 ports in the A1 window, and 81 flows on 9 distinct ports in
  the A2c window. The Wi-Fi link was degrading, so most scan packets never reached the capture.
- A port-count rule with K ≥ 10 can therefore not fire there. It does fire on A3 (24 ports).
- The K grid was fixed before the run and is not changed now.

Per the stop rule, R13 stops here.
- The R13 test captures (Stratosphere 162-2, 169-2, 189-2, 198-1, 67-3 and the two CSE-2018 hosts) were downloaded
  but are **never converted or scored**. They stay unseen.
- There is no R14 without the owner's decision.
- The live rule is unchanged.
