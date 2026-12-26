# Live lab: a simulated water plant for detector 3.4

**This is a simulation.** Two small programs play the controllers of a water tank and a chlorine dosing unit. An operator station, a plant server and an office computer talk to
them with real Modbus/TCP and HTTP packets inside one sealed container. The detector (`../v3_4/site_monitor34.py`, unchanged) reads those packets while they are sent.

It shows that the detector runs live. **It does not measure how good the detector is:** the plant and the scenarios were written by the same authors as the detector.
The measured results on recordings of other laboratories are in `../v3_4/REPORT_V3_4.md`.

It is separate from the Sentinel-AI live system: its own compose project, its own volumes, no Elasticsearch, no change to any score or alert of the dashboard.

## Start and stop

In this folder:

```
docker compose up -d --build
```

On Windows, `start-lab.cmd` and `stop-lab.cmd` do the same with a double click.

Open http://127.0.0.1:8095. The detector first learns the normal traffic for three minutes. After that the scenario buttons work. Run one scenario at a time and wait about
one minute after it, because the same alert within a minute is joined to the earlier line.

```
docker compose stop
```

The learned profile is kept. "Learn the plant again" on the screen starts a new learning period and clears the lists.

## What happens inside

| Part | File | Task |
|---|---|---|
| Network | `lab/net.py` | seven devices as network namespaces on one virtual switch |
| Plant | `lab/plant.py`, `lab/modbus.py` | controllers, operator station, server, office computer |
| Scenarios | `lab/scenarios.py` | seven fixed scenarios, one of them harmless |
| Reader | `lab/pk3live.c` | the packet reader `../v3_4/pk3s7.c`, with its output flushed five times a second |
| Detector loop | `lab/monitor.py` | learns, then judges the last hour again every ten seconds and joins the results into alerts |
| Control | `lab/lab.py` | starts everything, carries out the requests of the screen |
| Screen | `lab/viewer.py`, `lab/screen.*` | shows alerts beside what the lab really did |

An **urgent** alert means that something is probably wrong. A **check** item means that something is new; a person can approve it, and the detector then learns the traffic of that device.

## What was checked on 2026-12-26

This says that the lab works, not how accurate the detector is.

- Each scenario at least once in a freshly learned lab of its own: all six attack scenarios raised an urgent alert within 12 seconds, the harmless laptop only a "check" item.
- All seven scenarios one after the other in one lab, started with the buttons of the screen: all six attacks raised an urgent alert after 3 to 20 seconds. The laptop was approved
  and started a second time without any new item.
- Quiet traffic without a scenario: no alert in 11 minutes.
- No packet arrived too late to be judged. Memory: about 170 to 210 MB for the plant and 11 MB for the screen.
- An error was found and corrected on the way: things that happened in the first moment of a ten-second window could be left out of the alert list. A test now covers this.

## Safety

- The plant container has no network (`network_mode: none`). The simulated attacks cannot leave it, and nothing in them is real malware.
- It holds `NET_ADMIN`, `NET_RAW` and `SYS_ADMIN` and runs without the AppArmor profile, because it builds network namespaces. That is more than an ordinary container gets, so do
  not add anything else to it.
- The screen is a second container without any capability. It listens only on this computer (`127.0.0.1`), reads the state read-only and can pass on only three fixed requests.
- The screen has no login. Do not publish its port.

## Limits

- The plant is much more regular than a real one, so few false alerts here say nothing about a real plant.
- A learning period of three minutes is enough only for this plant. A real site needs days without an attack.
- After an approval the device counts as known for everything the detector learned from its traffic so far. Approve only what a person has checked.
- The detector remembers one hour. After a restart it keeps the learned profile, but not the hour or the alert list.

