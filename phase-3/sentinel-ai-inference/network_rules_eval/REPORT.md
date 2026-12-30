# Counting rules (network_rules.py) on saved recordings

Offline, 30 December 2026. The rules come from the group member's repository (Umair1103/Sentinel-AI, commit b0b8500). They count
pings, scans, floods and repeated logins in packet headers. No AI. **They are not live.** They run only inside `live_traffic.py`.

## Result

| Recording | Hours | Packets | Attacks found | Alerts outside attacks |
|---|---|---|---|---|
| Home Wi-Fi, 23 Dec 2026 | 0.42 | 190,497 | no attacks in it | **0** |
| CICIDS2017 Monday (normal day) | 8.09 | 11,709,971 | no attacks in it | **0** |
| CICIDS2017 Tuesday | 8.12 | 11,551,954 | 2 of 2 | 1 |
| CICIDS2017 Wednesday | 8.46 | 13,788,878 | 2 of 5 | 1 |
| CICIDS2017 Thursday | 8.10 | 9,322,025 | 1 of 5 | 1 |
| CICIDS2017 Friday | 8.05 | 9,997,874 | 1 of 3 | 1 |
| Lab Wi-Fi, 21 Dec 2026 | 2.37 | 3,464,433 | 3 of 5 usable | 45 with their settings, **0 with ours** |

- The four CICIDS alerts outside attacks are the same event each day: 192.168.10.51 tries 32 ports of 185.170.48.239 in about
  20 s. The labels call it normal, so it counts as a false alert.
- An attack counts as found when a finding names both computers and overlaps its time (5 s tolerance).

## One change: `arp_sweep` is off

With their settings `arp_sweep` gave 45 alerts in 2.37 hours (about 19 per hour) on the lab capture, all from ordinary devices on the
campus Wi-Fi. It is switched off in `network_rules.json`. **This was decided on the lab capture, so "0 with ours" there is not an
independent result.** No other limit was changed, and the other rules do not depend on it, so the replay was not repeated.

## Attack by attack, next to our 8 Suricata rules

| Attack | Counting rules | Our Suricata rules (`suricata_compare/REPORT.md`) |
|---|---|---|
| Lab A1 nmap SYN scan | Found | Found |
| Lab A2c nmap service scan | Found | Found |
| Lab A3 nmap UDP scan | **Missed** (no UDP rule) | Found only by a free ET Open rule |
| Lab A4 SMB wrong password x10 | **Missed** (10 tries, limit is 20 per minute) | Found |
| Lab A5 SYN flood | Found | Found |
| FTP-Patator, SSH-Patator | Found | Found |
| DoS Slowhttptest | Found | Found |
| DoS Hulk | Found, but 1,070 s after its first flow | Found |
| DoS Slowloris, GoldenEye | **Missed** | Found |
| Infiltration port scan | Found | Found |
| Friday port scan | Found, but 3,373 s after its first flow | Found |
| Friday DDoS | **Missed** (its connections are completed) | See that report |
| Friday Botnet | **Missed** | Found, but that rule was written on Friday |
| Heartbleed, web attacks, infiltration | **Missed** | Missed (some found by ET Open) |

Lab A2a and A2b are left out: no attack packet reached the PC.

## What this means

- Few false alerts: 4 in about 41 hours of CICIDS2017 traffic, none on the home Wi-Fi.
- They find fewer attacks than our Suricata rules and nothing that those rules miss. Their advantage is cost: no extra program and
  about 20 MB of memory, against up to 1.7 GB for Suricata.
- They add an alert within seconds where the AI path needs one to two minutes. They do not replace it.

## Limits

- The home capture is only 25 minutes. A longer quiet capture is needed before going live.
- CICIDS2017 is from 2017 and one office network. The limits were chosen by somebody else; how is not known.
- Slow scans, UDP scans, completed floods and fewer than 20 logins a minute are not found.

Numbers: `results.json` (their settings). Run again: `replay.py CAPTURE out/NAME.json`, then `judge.py`.

In `results.json`, the addresses of the campus Wi-Fi recording (`lab`) are replaced by labels such as `host-01`, one label per address.
