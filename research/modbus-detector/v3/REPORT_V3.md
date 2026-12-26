# Modbus detector, version 3: result (2026-12-26)

**Newer version:** `../v3_2/REPORT_V3_2.md` (fewer false alerts).

**Status:** research code on main since 2026-12-26, not live. All data are public recordings from laboratories; no real power plant was available.

## 1. Answer in short

1. Version 3 reads packets directly, so it no longer misses attacks that the flow exporter drops.
2. **Blind test on a power distribution-grid laboratory (Data4Cyber): 964 of 966 attack windows were flagged.** During the
   three man-in-the-middle attacks, 350 of 350 windows were flagged without using the "unknown device" check.
3. **False alerts are the weak point.** In the same blind test, 149 of 262 normal windows were flagged. In a second blind test on
   normal traffic of a real robot cell (NIST), 1,420 of 3,360 windows (42%) were flagged. These are mostly known computers
   using a service that a 30 to 35 minute learning period had not shown.
4. Splitting alerts into "urgent" and "review" brings the NIST figure to 269 of 3,360 (8%), 210 of which come from one recording
   in which a firewall was replaced. This split was added after the blind tests, so these figures are not blind.
5. Attacks that change a price signal on MQTT (S6 and S7) are not Modbus attacks and were **not detected as such**.

## 2. What changed

| Weak point of version 2 | Change |
|---|---|
| 4 of 27 man-in-the-middle flows in ELEGANT | Checks for two network cards on one address, one card on two addresses, and slow answers |
| Floods missing from the flow file | Packets are read directly (`pk3.c`), without CICFlowMeter |
| Compromised field device: false status values and delays | Checks for status bits never seen before, late answers and duplicate answers |
| 84% false alerts on AegisOT | A replaced network card is reported once; the recording host's own card is ignored; repeats form one incident |
| ML did not transfer to new laboratories | ML is trained only on the site's own normal traffic, and it raises no alert (see section 5) |

Every limit is learned from an attack-free recording of the same site. Value-jump and status checks start after one hour of
learning and range checks after one day. All results are per 10-second window.

## 3. Development data (not blind)

The eight earlier data sets were used to design the checks. 8,269 of 8,365 attack windows (98.9%) and 993 of 137,230 normal windows
(0.7%) were flagged. False alerts are uneven: 24% on AegisOT, 16% on one Lemay layout, 0.01 to 0.03% on CIC and Coimbra. In the compromised field
device case all attack types were flagged in 95 to 100% of windows. Details: `results/v3_dev.txt`.

The AegisOT figure cannot be compared directly with the earlier 84%, which counted flows and not windows.

## 4. Blind tests

The two data sets were named before development began (`results/v3_plan_A.txt`). Code hashes were frozen (`v3_frozen.txt`), the
test plan was written (`v3_plan_B.txt`), and each set was scored once. The NIST secondary run was re-implemented to use less memory after the first
attempt ran out of memory, before any NIST score had been seen.

### 4.1 Data4Cyber, learning period: the 30-minute S0 recording

| Scenario | Attack windows flagged | Normal windows flagged |
|---|---|---|
| S1 Industroyer-style control of the solar plant | 110 of 112 | 2 of 74 |
| S1 second recording | 187 of 187 | none available |
| S2 Industroyer-style control of the battery | 184 of 184 | none available |
| S3 man-in-the-middle, battery meter halved | 189 of 189 | none available |
| S4 man-in-the-middle, loads and solar plant | 143 of 143 | 34 of 46 |
| S5 man-in-the-middle, loads, solar plant and battery | 151 of 151 | 26 of 36 |
| S6 manipulated MQTT price signal | no Modbus attack | 39 of 58 |
| S7 the same, recorded eight months later | no Modbus attack | 48 of 48 |

- Labels are those of the data set authors.
- **S1 and S2 are found almost only because the attacker is a new device.** The same commands from an already known computer
  would probably pass unless they used new registers or functions.
- In S3, S4 and S5 the checks for network cards and broken or duplicate answers fired in all 350 impact windows.
- Three recordings have no gradable normal windows, because the attacker's computer is active throughout.
- In S4, S5 and S6 most false alerts are one known computer (192.168.1.11) using a service not seen in S0, one day later. In S7
  the site itself had changed. Learning again after such a change is necessary.

Adding the quiet minutes before the attack in each recording to the learning period (secondary run) did not change the attack result. It
lowered S5 to 10 of 32 normal windows; S4 stayed at 34 of 46.

Same recordings, learned on S0. A flow alert marks every window that the flow spans.

| Detector | Attack windows flagged | Normal windows flagged |
|---|---|---|
| v4, normal threshold | 966 of 966 | 262 of 262 |
| v4, site threshold | 939 of 966 | 259 of 262 |
| Version 2 | 879 of 966 | 245 of 262 |
| **Version 3** | **964 of 966** | **149 of 262** |

Both v4 results are useless as alarms, because nearly every window is flagged. This comparison is hard on the flow detectors: one alert on a long flow marks many windows.

### 4.2 NIST robot cell, real equipment, no attacks

| Run | Normal operation, 16 recordings | Authorised scanners, 4 recordings |
|---|---|---|
| Learned from the first 35-minute recording only | 1,420 of 3,360 windows, 168 incidents | 373 of 840 windows, 85 incidents |
| Learned from all earlier non-scanner recordings | 707 of 3,360 windows, 91 incidents | 337 of 840 windows, 65 incidents |

Scanner alerts are correct behaviour: a scan was running. In the normal recordings the network was changed on purpose between experiments
(backup, new firewall, new cabling), so part of the alerts report real changes. They are still counted as false.

## 5. Machine learning

An isolation forest trained on each site's own traffic was tested on the development data. It found no attack type that the other checks missed, and
raised the false-alert rate on the compromised field device data from 0.03% to 3.1%. It is therefore computed for information only.

## 6. Urgent and review levels (added after the blind tests)

"Urgent" covers changed control traffic and an unknown device that sends Modbus requests. "Review" covers new devices and services.

| Data | Urgent windows |
|---|---|
| Data4Cyber attack phases, S1 to S5 | 620 of 625 |
| Data4Cyber normal windows | 50 of 262 (44 of them in S7) |
| NIST normal operation | 269 of 3,360 (firewall replacement 210, image backup 44, others 15) |

These numbers need a new recording before they can be called blind.

## 7. Limits to state

1. Known-device attacks inside normal registers and values are not covered by the blind test.
2. Network-card checks work only where the recording point sees the original Ethernet addresses. An attacker who copies the
   address is then only visible through slow or duplicate answers.
3. Learning periods in the blind tests were 30 to 35 minutes. A real site should learn for at least several days; no public recording found
   allowed this to be tested.
4. Only Modbus/TCP content is understood. IEC 104, DNP3 and MQTT content is not.

## 8. Sentence for the viva

"In a blind test on public recordings of a distribution-grid laboratory, the research detector flagged 964 of 966 ten-second windows
that contained attack traffic, but it also flagged 149 of 262 normal ones after only 30 minutes of learning. It needs a longer learning
period before it could be used."

Data: Data4Cyber, doi 10.5281/zenodo.24105329, CC BY 4.0. NIST cybersecurity for smart manufacturing, collaborative robotics, U.S. Government work.
