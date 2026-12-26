# Modbus detector, version 3.2: fewer false alerts (2026-12-26)

**Newer version:** `../v3_4/REPORT_V3_4.md` (attacks on ordinary computers).

**Status:** research code on main since 2026-12-26, not live. All data are public recordings.

## 1. Answer in short

1. **False urgent alerts fell sharply.** In a blind test on a second day of a real factory cell (TU Wien, 10.5 hours of normal traffic),
   86 of 3,788 normal windows (2.27%) raised an urgent alert, in 4 incidents. Version 3 on the same day: 271 windows (7.15%), 190 incidents.
2. All 86 windows have one cause: the control station began to read a device (192.168.10.201) that was absent the day before.
   This is a real change that an operator would approve once.
3. **The price is weaker detection of attacks that do not touch the controllers.** The attacks in this factory were aimed at office-type
   machines. Version 3.2 raised no urgent alert that can be attributed to the careful ("stealth") attacker. It raised one "review" item for the attacker
   when it first appeared, and one for each of its three targets.
4. An earlier attempt, version 3.1, **failed** its first factory test: 1,399 of 2,253 normal windows (62%). That result is kept in this report.
5. Longer learning did not help here. Half an hour, two hours and 14.7 hours of learning all gave the same 86 windows. The gain came from better rules.

A "window" is 10 seconds. An "incident" joins alerts of the same check and device with gaps of up to 30 minutes.

## 2. What changed

| Cause of false alerts in version 3 | Change |
|---|---|
| Known computers opening new internet addresses | For internet servers only the port is compared |
| Random high ports of Windows | Ports from 49152 count as one service |
| New device, service or packet lifetime repeated in every window | Reported once, as "review" |
| Replaced router or firewall | Reported once, as "review" |
| Measured values that jump (version 3.1 failure) | Reported once per device, as "review" (version 3.2) |

"Urgent" now means that control traffic changed, an unknown device spoke to a controller, or a scan or flood took place.

## 3. Blind tests

Data sets were named before development (`results/plan_1_data_choice.txt`), scoring rules were written before scoring (`plan_2`, `plan_3`), and code hashes were frozen.

| Test | Version | Normal windows with an urgent alert | Incidents | Review items | Attack windows with an urgent alert |
|---|---|---|---|---|---|
| ICS 2025 laboratory, normal, 2.3 h | 3.1 | 0 of 838 | 0 | 0 | none in this recording |
| ICS 2025 laboratory, attack | 3.1 | 0 of 2 | 0 | 0 | 125 of 127 |
| Factory, October day, 6.3 h | 3.1 | **1,399 of 2,253 (62%)** | 1 | 23 | 81 of 81, but see below |
| Factory, November day, 10.5 h | 3.2 | **86 of 3,788 (2.27%)** | 4 | 38 | 559 of 1,853, but see below |

The factory rows use the longest learning period (10.3 and 14.7 hours).

**The attack numbers of the factory must not be quoted as detection rates.**

- November: 558 of the 559 windows were flagged because of the new device 192.168.10.201, which happened to be active at the same time as the attack.
  The attacker sent nothing to a controller. The other alerts are 16 windows of a known computer (.139) contacting many addresses,
  which cannot be attributed to the attacker, and one window in which an attacked machine contacted a controller.
- October: most of the 81 were flagged by the faulty value check. Without it, version 3.2 flags 20 of 81, 18 of them for the attacker's scan.

**ICS 2025, process-fault recording:** all 951 windows were flagged, in 4 incidents. During faults one known PLC keeps writing a register
that it never wrote in normal work. The detector cannot tell a process fault from an attack. Version 3 had also raised no false
alert on the normal part of this set, so it shows no improvement there.

**Factory, day with a flood attack (not labelled by its authors):** eight files, each 40 to 70 seconds, were scored. The flood alert was raised in every window.
Files 000 to 022 were not read, because they use a packet format the reader did not know at first. Of the later files only a sample (023 to 025 and every fifth
up to 050) was scored; the plan had also named the last files, and those were not scored.

### Learning period, November day, version 3.2

| Learned from | False urgent windows | Review items |
|---|---|---|
| 30 minutes | 86 of 3,788 | 26 |
| 2 hours | 86 of 3,788 | 31 |
| 2.2 hours before the first attack | 86 of 3,788 | 18 |
| 14.7 hours | 86 of 3,788 | 38 |

## 4. Development data (not blind)

| Data | Normal windows, urgent | Attack windows, urgent |
|---|---|---|
| Data4Cyber (version 3: 149 of 262) | 50 of 262, 44 of them in one recording made after the site had changed | 623 of 625 attack-phase windows |
| NIST robot cell (version 3: 1,420 of 3,360) | 59 of 3,360 (1.8%) | none in this data |
| NIST during permitted security scans | 244 of 840 | none in this data |
| CIC Modbus | 3 of 69,233 | 704 of 704 |
| CIC, compromised field device | 13 of 44,355 | 269 of 271 |
| Coimbra | 1 of 15,406 | 4,371 of 4,371 |
| ELEGANT, three recordings | 0 of 1,193 | 335 of 335 |
| ICS-Flow | 0 of 405 | 215 of 215 |
| AegisOT | 856 of 3,746 (23%) | 700 of 700 |
| Cyber4OT | 0 of 248 | **802 of 1,726** |
| Lemay, attack recording | 1 of 91 | 37 of 43 |
| Lemay, 12-RTU layout | 40 of 253 (16%) | none in this data |

The NIST normal recordings also gave 271 review items in 9.3 hours. That is still a lot of reading for one operator.

## 5. Limits

1. The factory learning data were cleaned with the published list of attacker and target machines. A real site must start from a period known to be free of attacks.
2. Slow scans and attacks between ordinary computers give only one review item (Cyber4OT, factory). The normal network detector of the project has to cover those.
3. A value attack that uses normal registers now gives one review item, not an urgent alert.
4. The benign weeks of the factory data set were not used: they are not in the mirror, and the original host was not reachable from the test machine.
5. One factory and one laboratory cannot show how the detector behaves at another site.
6. Only Modbus/TCP content is understood.

## 6. Sentence for the viva

"On an unseen day of a real factory network, the research detector raised urgent alerts in 2.27% of normal ten-second windows, four incidents in
ten and a half hours. It watches the control traffic. Attacks on ordinary computers in the same network give only a review note."

## 7. Files

`site_monitor32.py` (frozen, needs `../v3/site_monitor.py`), `pk3thin.c` (packet reader; build with `gcc -O2 -o pk3thin pk3thin.c -lm`), `test_site_monitor32.py`,
`results/` (plans, hashes, raw output). The class is still named `SiteMonitor31` because the file was frozen under that name.

Data: TU Wien, doi 10.48436/ghdc6-45k78, CC BY 4.0. ICS Dataset 2025, doi 10.5281/zenodo.17165850, CC BY 4.0.
