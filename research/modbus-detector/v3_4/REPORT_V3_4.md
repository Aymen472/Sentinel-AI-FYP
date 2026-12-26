# Industrial network detector, version 3.4: attacks on ordinary computers (2026-12-26)

**Status:** research code, not live. All data are public recordings from laboratories and one factory cell.

## 1. Answer in short

1. **Attacks on ordinary computers in an industrial network now raise urgent alerts.** Blind test on an emulated Sandworm attack against a power
   measurement system: 91 of 106 attack windows were flagged. Version 3.2 flagged 0 of 106. Every labelled network step
   (web shell, SSH, SMB, RDP, discovery) fell in a flagged window.
2. **False alerts did not grow with it.** In a blind test on normal days of a chemical-process laboratory, version 3.3 raised no more false windows than version 3.2.
3. That test also showed an old fault: the site's own router, moved to other ports, raised alerts all day in one normal recording and in one permitted scan. Version 3.4 repairs this.
4. Version 3.4 also reads open **Siemens S7** traffic. On five quiet days of a geothermal laboratory (130 hours, not seen before), 5 of 46,870 windows (0.01%)
   raised an urgent alert, in 3 incidents. All five were rare writes by the site's own console.
5. The detector still needs an attack-free learning period at each site, and a new one after the site is rebuilt.

A "window" is 10 seconds. An "incident" joins alerts of the same check and device with gaps of up to 30 minutes.

## 2. New checks

| Check (all urgent) | Meaning |
|---|---|
| `slow_scan` | One sender reaches many new targets within an hour: 20 for a known computer, 6 for an unknown device |
| `unknown_login` | An unknown device opens remote login, remote control or file sharing |
| `new_login` | A known computer opens a remote login it never used before |
| `calls_back` | A computer opens a connection to an unknown device that had contacted it before, as a reverse shell does |
| `intruder_contact` | The unknown device of one of these alerts is still exchanging packets with its partner |
| `unknown_at_machine` | An unknown device contacts a controller that speaks S7, IEC 104, DNP3, OPC UA, EtherNet/IP or synchrophasor |
| `s7_new_function`, `s7_new_write`, `s7_high_rate` (3.4) | S7 commands, write targets or request rates not seen while learning |

The limits were chosen on development data only. Known computers reached at most 13 new targets per normal recording there.

## 3. Blind tests

Data sets were named from their catalogue text, code was frozen (hashes in `results/`), scoring rules were written, and each set was scored once.

### 3.1 Version 3.3

| Data | Version 3.2 | Version 3.3 |
|---|---|---|
| Sandworm emulation, attack windows | 0 of 106 | **91 of 106** |
| NIST process control, 8 normal recordings without router change (4 h each) | 28 of 11,520 false windows | 28 of 11,520 |
| NIST process control, PL002 (router on other ports) | 1,440 of 1,440 false | 1,440 of 1,440 false |
| NIST, two recordings with permitted scans | 1,546 of 2,880 | 1,550 of 2,880 |

- The Sandworm recording has only 3.5 minutes before the attack, and only one window without the intruder. It says **nothing about false alerts**.
- The labels name the intruder's addresses. The alerts named the same main address (192.168.126.20).
- **The incinerator recordings could not be used.** The part that can be read holds almost no control traffic, and the S7 traffic in one attack recording is in the protected
  form. The attack recordings raised no urgent alert, so none of these attacks was detected.

### 3.2 Version 3.4, geothermal laboratory (S7)

Learned from the first three of 13 daily recordings.

**The plan was wrong on one point.** It assumed that all 13 "train" recordings are normal. Five of them are not. Plain packet counts, made after the score and without the
detector (`results/geothermal_plain_counts.txt`), show up to 248 senders instead of 6, two cards on one address and connection floods in the recordings of 9 to 13 October. The other
recordings have exactly 6 devices, one card per address and no connection starts. The split below was therefore made after scoring.

| Recordings | Result of version 3.4 |
|---|---|
| Five quiet recordings, 130.3 h | **5 of 46,870 windows, 3 incidents, 0 review items** (version 3.2, which cannot read S7: 0) |
| Five recordings with signs of attack, 9 to 13 October | Alerts for card conflicts, scans, S7 functions and writes not seen before |
| Two test recordings with signs of attack, August | The same kinds of alerts, but see the next row |
| Two quiet test recordings, August | **All 8,530 windows flagged**: two controllers had exchanged their network cards in the ten months since learning |

No detection rate is given, because the attack times are only published at the original site, which the test machine could not reach.

**Learning period.** One and three quiet days gave the same result. Seven days did worse at finding attacks, because two of those days contained attacks and
the detector learned them as normal. A clean learning period matters more than a long one.

## 4. Development data (not blind)

| Data | Version 3.2 | Version 3.4 |
|---|---|---|
| Factory, October, attack windows | 20 of 81 | 81 of 81 |
| Factory, November ("stealth"), attack windows caused by the attack | at most 17 of 1,853 | 1,305 of 1,853 |
| Factory, normal windows, October / November | 0 of 2,253 / 86 of 3,788 | 36 of 2,253 / 86 of 3,788 |
| Cyber4OT, attack windows | 802 of 1,726 | 1,536 of 1,726 |
| NIST robot cell, normal windows | 59 of 3,360 | 56 of 3,360 |
| NIST process control, 9 normal recordings | 1,468 of 12,960 | 0 of 12,960 |
| AegisOT, normal windows | 856 of 3,746 | 870 of 3,746 |

The other data sets kept their earlier results (`results/development_v34.txt`). The 36 new windows in October come from two machines that call back to a device they had met before,
partly on ports often used by attack tools. They may belong to the attack, but the published labels do not say so, so they count as false.

## 5. Limits

1. The learning period must be free of attacks. The detector cannot check that by itself.
2. After planned work on the network (new cards, new controllers) the site must be learned again or the change approved.
3. An intruder who works from a known computer and only uses contacts that computer already had is not found by these checks.
4. Protected S7 (S7comm-plus) hides its content from every passive listener. Only new devices, logins and scans can be seen there.
5. The S7 checks were tested on one laboratory, without attack labels.
6. While a flood with false addresses is running, a router on another port can still be mistaken for a man in the middle.
7. Permitted scans raise alerts. The operator has to announce them.

## 6. What connecting it to the live system would take

Read from the code on main on 2026-12-26. Nothing below has been built into the live system. A separate, sealed simulation that runs the detector live is in `../live-lab/`.

1. **Traffic.** The laptop sees no industrial traffic. The detector needs a mirror port of a plant network, or a small lab with a simulated controller, or a replayed public
   recording that is clearly marked as recorded.
2. **Packet reader as a service.** `pk3s7.c` must run in a container that receives short capture files. The present live path (`live_flow_receiver.py`) receives flows, which
   do not contain Modbus or S7 commands.
3. **Memory between files.** Today the detector judges a whole recording. Live, "first time" and "within an hour" must be remembered across files and restarts.
4. **Learning and approval.** A learning mode, a stored profile per site, and a button to approve a review item.
5. **Alerts.** A separate index such as `sentinel-ot-alerts`, a role that may write only there, and a separate panel in the dashboard. It should not change the
   network score until it has been measured on the user's own traffic.
6. **Checks.** The project's full verification must still report 0 FAIL.

## 7. Sentence for the viva

"The research detector for industrial networks learns one site's normal traffic. On an unseen emulation of a Sandworm attack it raised urgent alerts in 91 of 106 ten-second windows
with the intruder. On 130 quiet hours of another laboratory it raised five. It is not connected to the live system, because we have no industrial network to connect it to."

## 8. Files and data

`site_monitor33.py`, `site_monitor34.py` (both frozen), `pk3s7.c` (build: `gcc -O2 -o pk3s7 pk3s7.c -lm`), `test_site_monitor34.py`, `results/`. They need `../v3_2` and `../v3` on the Python path.

Sandworm APT emulation, doi 10.5281/zenodo.16911636. Geothermal well, doi 10.5281/zenodo.23610536, CC BY 4.0. Incinerator, doi 10.17632/vpcr4wpgfd.4, CC BY 4.0.
NIST process control system, U.S. Government work. The copies came from the public mirror SackOfHacks/ICS-PCAP-Challenges, with archive hashes checked.
