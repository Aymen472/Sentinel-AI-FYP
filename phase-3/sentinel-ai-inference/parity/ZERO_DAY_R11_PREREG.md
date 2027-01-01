# Zero-day R11 pre-registration: TLS client fingerprint (JA3) novelty per host

Written 1 Jan 2027, before any R11 download, design run or scoring. Committed and pushed before any test capture is
downloaded. Ledger: `ZERO_DAY_ROUNDS.md` (R11 row). No amendment after this commit.

## Hypothesis

Malware that talks over TLS often uses its own TLS library or settings, so its ClientHello gives a JA3 fingerprint
the infected computer did not use before the infection. Every earlier detector (v11m, beacon v2, FM, self-baseline)
looked at flow sizes and timing; none looked at TLS handshake content. A new fingerprint on a host, that is also rare
among known benign computers, may flag malware the flow detectors miss.

## Exact feature

- Source: every TLS ClientHello in the pcap (`tls.handshake.type == 1`), on any TCP port (443 and other TLS ports;
  Wireshark's TLS heuristics). Extracted with tshark 5.0.1 (`C:\Program Files\Wireshark\tshark.exe`, already
  installed), streaming `-T fields` output line by line; no file is read whole into memory. Fields: frame time (UTC),
  ip.src, tcp.srcport, ip.dst, tcp.dstport, `tls.handshake.ja3` (MD5 JA3 hash). DTLS/QUIC are out of scope.
- Host = the ClientHello's source address (internal host).
- Learning window L per host: from the host's first ClientHello, **4 h**, or the first 25% of that host's
  ClientHello time span in the capture when that is shorter. (Change from the brief, stated here before any run: the
  owner lab capture is about 2 h and CTU-Normal-12 is 21 min, so a fixed 4 h window would learn everything and score
  nothing.)
- Host baseline = the set of JA3 hashes the host sent inside its learning window; frozen after L.
- Novel: a ClientHello after L whose JA3 is not in the host's baseline.
- Prevalence of a JA3 = the number of distinct SEEN benign hosts (seen CTU-Normal hosts R2b-R8, the owner's lab and home
  TRAIN halves) that sent it at least once.
- **JA3 alert** = novel AND prevalence <= p. p is the single threshold, chosen on seen data (below).
- Alerted unit for the flow metrics: a Java CICFlowMeter flow is a JA3 alert if a JA3-alerted ClientHello has the same
  (src IP, src port, dst IP, dst port, TCP) and falls inside the flow's time span (+-120 s for clock rounding).
  Non-TLS traffic can never be a JA3 alert; this limit is stated now.

## Threshold on SEEN data only

- Seen pcaps already on disk: malware and normal captures of R2b, R3, R4, R5, R6, R8 (`phase-2/sentinel-ai-ml/data/...`)
  and the owner captures (`D:\lab_20261221\lab_eth.pcapng`, `D:\live_20261223\live_eth.pcapng`, TRAIN half = first
  half by time). The owner TEST halves are never used for the threshold.
- Prevalence is counted leave-one-capture-out: a seen capture's own hosts never count toward the prevalence used to
  score that capture.
- Grid p in {0, 1, 2, 5, unlimited}. Allowed p: every seen benign site (each CTU-Normal capture, owner lab TRAIN half,
  owner home TRAIN half) under 5% flow FPR for E2+JA3, or not above E2 alone where E2 alone is already at or over 5%.
  Chosen p: highest pooled seen malware-flow recall of E2+JA3 (tie: lower pooled benign FPR). If no p is allowed, R11
  fails at design, the test set is not downloaded, and the stop rule applies.

## Variants and single scoring rule

Variants: **E2** (live rule v11m_combo, unchanged), **JA3 alone**, **E2+JA3** (E2 alert OR JA3 alert; JA3 alerts do
not feed the E2 escalation). The unseen set is converted (Java CICFlowMeter, 1200m heap, untruncated check as R8) and
tshark-parsed, then scored ONCE with the frozen p. Reported: malware-flow recall pooled and mean over captures, each
with capture-bootstrap 95% ranges (2000 resamples) and per capture; infected hosts caught (Wilson 95%); normal-capture
FPR with bootstrap range; owner network FPR (lab + home TEST halves) and lab steps A1-A5; the share of malware flows
that are TLS at all.

**R11 passes only if all hold:** (a) E2+JA3 pooled malware-flow recall on the unseen set is more than 1 point above
E2; (b) every unseen normal capture is under 5% FPR with E2+JA3, or not above E2; (c) owner TEST-half FPR under 5%;
(d) A1-A5 all caught (they are not TLS, so this rests on E2).

## Stop rule

If R11 fails at design or fails the single scoring, the result is reported as it is and the zero-day line stops:
no R12 without a new decision by the owner. Pass or fail, the live decider (v11m_combo) is not changed before the
owner has seen the results.

## Unseen test set

Selection rule, fixed before downloading (index, directory, README and Zeek `bro/` listing pages were read on 1 Jan 2027
for names, sizes, hosts and the size of `ssl.log`; no traffic file was opened):
- Malware: Stratosphere CTU-Malware-Capture-Botnet-200 to 249 (just before the R8 range), number order; one main pcap of
  15-600 MB; a named family (a publisher "?" guess counts; not a category such as PUP.Adware, Trojan, Trojan.Agent,
  Trojan.Banker, Toolbar, trojandownloader, a URL or "??", not a script language such as AutoIt, not a heuristic label
  such as WisdomEyes); a family not used in any earlier round (Neris, Donbot, Qvod, Rbot, NSIS, Virut, Sathurbot,
  Artemis, Ursnif, CCleaner, Dridex, Trickster/TrickBot, WebCompanion, Cobalt, BitcoinMiner, Adload, Mansabo, XMRig,
  CoinStealer, Simda, HTBot, Dynamer, Hancitor, Sennoma, Emotet, WannaCry, Razy; nor CTU-13 or CSE-2018 bots) or earlier
  in this list; and the capture's Zeek `ssl.log` at least 100 KB (it contains TLS). None of CTU-13 1-13 (42-54), the
  R4, R5, R6 or R8 captures is eligible.
- Result, **5 malware captures**:

| Key | Capture | pcap | Size | Infected host | Zeek ssl.log |
|---|---|---|---|---|---|
| mal_217_bikf | 217-1 Trojan.BIKF (PUA) | 2017-02-22_win8.pcap | 155 MB | 192.168.1.118 | 887 KB |
| mal_219_kovter | 219-1 Kovter.B? | capture_win9.pcap | 31 MB | 192.168.1.119 | 218 KB |
| mal_224_zbot | 224-1 Zbot? Gootkit? | capture_win11.pcap | 52 MB | 192.168.1.121 | 143 KB |
| mal_231_corebot | 231-1 W32/CoreBot | 2017-02-27_win15.pcap | 167 MB | 192.168.1.115 | 2.1 MB |
| mal_232_taobao | 232-1 Win32/Taobao.PUA | 2017-02-27_win18.pcap | 314 MB | 192.168.1.128 | 1.9 MB |

  Skipped in order: 200 AutoIt; 201 BundleApp, 209, 210, 213, 222, 230-x ssl.log under 100 KB; 220 "??"; 221-1 under 15 MB; 202
  PUP.Adware; 203, 206, 211-x, 215-x, 221-2 over 600 MB; 204 Toolbar; 205-x URL names; 207, 223 under 15 MB; 208-1, 214,
  216, 225, 226-x, 229, 233, 234, 236 no ssl.log; 208-2 no name; 219-2 Kovter again; 219-3 WisdomEyes; 227
  trojandownloader; 218, 228, 246, 248, 249 Dridex; 235, 245 Banker (category); 237 Taobao again; 238-244, 247 TrickBot.
- Benign, **2 normal captures**: every CTU-Normal capture not used in any earlier round with one main pcap of
  100 MB-2 GB and a Zeek ssl.log: **CTU-Normal-12** (2013-12-17_capture1.pcap, 809 MB, host 10.0.0.46, 21 min, Linux,
  mostly Deluge P2P, port-80 TCP removed by the publisher, ssl.log 50 KB) and **CTU-Normal-31** (2017-05-01_normal.pcap,
  725 MB, host 10.0.2.15, Kali, HTTPS to Alexa top sites, ssl.log 2.8 MB). Skipped: Normal-5 (no pcap), Normal-9 and
  Normal-13 (under 1 MB).
- Owner network: lab 21 Dec and home 23 Dec TEST halves, as every round.

## Risks stated now

- Stratosphere malware runs from the start of each capture, so its own fingerprints may fall inside the 4 h learning
  window and be learned as normal; later new fingerprints are what this feature can catch.
- Malware that uses the Windows TLS stack (schannel) shares the JA3 of normal Windows programs (high prevalence), so
  it will not alert.
- Several captures were made behind the publisher's MITM proxy; the host's ClientHello still reaches the wire, but
  this is untested.
- Two normal captures only, and one is 21 minutes long: the normal FPR range will be wide.

## Notes added 2 Jan 2027, before the design run (nothing about the R11 rule, grid or scoring changes)

- Stop rule lifted by the owner (1 Jan 2027 19:06 UTC: keep going toward >95% recall and <5% FPR). If R11 fails, the
  result is still reported as it is, and any next round needs its own pre-registration and a new unseen set.
- The unseen captures are downloaded while the seen JA3 extraction runs (to use the night). Only the fetch script's
  untruncated check (packet header lengths of the first 20,000 packets) and SHA-256 touch them; they are not parsed,
  converted or scored before the design JSON is committed. If the design fails, they stay unscored.
- Extraction runs one tshark at a time with >= 700 MB free; the design run waits for >= 2 GB free.

## R11 outcome (2 Jan 2027, single design run, SEEN data only): FAILED at design; the unseen set was NOT scored

No p is allowed. Seen data, leave-one-capture-out prevalence:

| p | Malware flows E2+JA3 (bootstrap 95%) | E2 alone | JA3 alone | Benign FPR E2+JA3 (95%) | E2 alone | Sites over 5% and above E2 |
|---|---|---|---|---|---|---|
| 0 | 53.43% (23.6-71.1) | 53.41% (23.6-71.1) | 0.026% | 2.69% (2.11-3.45) | 2.27% (1.84-2.83) | owner home 18.98% (E2 4.16%), CTU-Normal-14 6.78% (E2 3.59%) |
| 1 | 53.44% | 53.41% | 0.035% | 2.71% | 2.27% | home 22.99%, Normal-14 6.78% |
| 2, 5 | 53.44% | 53.41% | 0.035% | 2.73% | 2.27% | home 22.99%, Normal-14 7.82% |
| unlimited | 53.46% | 53.41% | 0.059% | 2.73% | 2.27% | home 22.99%, Normal-14 7.82% |

Why it fails, from the seen data:
- Malware is almost never novel: most malware captures send only 1-3 distinct JA3s, from the start, so the learning
  window learns them (and many use the Windows TLS stack, shared with normal programs). JA3 alone catches 0.03-0.06% of
  malware flows; the best captures are HTBot 2.4-8.2% and Neris 0.4%.
- Benign hosts are often novel: modern browsers reorder TLS extensions per connection, so one browser yields many JA3s
  (owner lab: 2,814 distinct JA3s in 8,987 ClientHellos). The owner home capture rises to 19-23% FPR.
- Clock alignment was fine (owner offsets -0.5 s and -0.3 s), so the failure is not a matching error.
The unseen R11 captures stay unconverted and unscored; a later round with its own pre-registration may use them.
