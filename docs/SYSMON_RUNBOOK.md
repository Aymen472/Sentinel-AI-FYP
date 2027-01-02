# Sysmon telemetry: install, check, undo

Status: **installed on 2 January 2027** (Sysmon 15.31).

Sysmon is a free Microsoft (Sysinternals) service that writes detailed events to the Windows event log. Sentinel-AI collects these:

| Event | What it records | Why |
|---|---|---|
| 1 | Process start: command line, parent, account, SHA-256 | Insider activity; adds the hash and the parent chain to what 4688 already gives |
| 3 | Connection: program, address, port, and whether this PC started it (Initiated) | Links a network flow to the program that made it |
| 12-14 | Change to a registry key that starts a program (Run keys, Winlogon, services) | Programs that make themselves start with Windows |
| 22 | DNS query: name and the program that asked | Beaconing: names behind repeated connections |

An include rule on `Initiated` gave 0 events in Sysmon 15.31, while an exclude rule for loopback worked, so direction must be filtered in the query
(`scripts/test_sysmon_network.ps1` repeats the test).

Events 4, 16 and 255 (Sysmon's own state, config change, error) are collected too, so that a stopped Sysmon can be seen.

## What this does and does not do

- It only collects logs. No detection rule, score or model reads them, so no detection result may be claimed from this step.
- The events go to a **separate index**, `sentinel-sysmon-YYYY.MM.dd`. The live insider job reads every event in `sentinel-windows-*`, and one of its
  rules already accepts Sysmon Event 1. In the same index, one command could raise a second alert under the account SYSTEM.
- Privacy: Event 22 records the sites every account on this PC looks up, and Event 1 records full command lines. Tell anyone who uses the PC.
  The retention policy of `sentinel-*` has no delete phase, so the events stay, also in the snapshots, until someone removes them.
- Blind spots: the config excludes a list of well-known Windows, advertising and CDN names to keep the volume down. A program that does its own
  DNS over HTTPS (browsers can) leaves no Event 22. Event 3 is then the only trace.
- An administrator can stop Sysmon.

Files: `phase-1/Sentinel AI/sysmon/sentinel-sysmon.xml` (Sysmon config, based on SwiftOnSecurity/sysmon-config v74, CC BY 4.0),
`scripts/enable_sysmon.ps1` (install and undo), `phase-1/Sentinel AI/logstash/pipelines/logstash.conf` (route), `scripts/es_least_privilege.py`
(write permission for the new index), `phase-1/Sentinel AI/winlogbeat.yml` and `.example` (templates; the live file is
`winlogbeat-9.5.2\winlogbeat.yml`, which is git-ignored and is changed by the script).

## 1. Bring the branch into the working folder

Normal PowerShell, Docker Desktop running:

```powershell
cd D:\Sentinel_AI_Project
git merge --no-edit sysmon-telemetry
```

If git says that local changes would be overwritten, stop there; nothing was changed.

## 2. Install

PowerShell **as administrator**:

```powershell
powershell -ExecutionPolicy Bypass -File "D:\Sentinel_AI_Project\scripts\enable_sysmon.ps1"
```

The download continues by itself after an interruption. On a very slow line, `Sysmon.zip` from Microsoft's Sysmon page can also be saved in the
Downloads folder first; the script then uses that file, after the same signature check.

The script stops at the first problem. In order, it: checks the preconditions; downloads Sysmon from `download.sysinternals.com` and checks the
Microsoft signature; updates the Elasticsearch role of Logstash only (its password is kept); restarts Logstash; installs Sysmon with the config; tests the new
Winlogbeat config, saves the old one and restarts the service. If Winlogbeat does not start, the old config is put back.

Log collection pauses for a few minutes while Logstash restarts. Winlogbeat continues from where it stopped, so Windows events are not lost.

Expected once: the Kibana rule "New service installed" raises alerts, because Sysmon installs a service and a driver. Close them with a note.

The script ends with a count for events 1, 3 and 22 (12-14 only appear when such a key changes). Each should be above 0 within a few minutes of normal use.

Once Sysmon runs, keep this branch merged in whatever branch is checked out, `main` included. With an older `logstash.conf` on disk, the next
Logstash restart would send Sysmon events to `sentinel-windows-*`, where the live rules read them.

## 3. Check in Kibana

1. Stack Management > Data Views > Create: name `sentinel-sysmon`, pattern `sentinel-sysmon-*`, time field `@timestamp`.
2. Discover, last 15 minutes:
   - DNS: `winlog.event_id : 22` with columns `winlog.event_data.Image`, `winlog.event_data.QueryName`
   - Network: `winlog.event_id : 3` with columns `winlog.event_data.Image`, `winlog.event_data.DestinationIp`, `winlog.event_data.DestinationPort`
   - Processes: `winlog.event_id : 1` with columns `winlog.event_data.Image`, `winlog.event_data.CommandLine`, `winlog.event_data.ParentImage`
3. In `sentinel-windows-*`, `winlog.channel : "Microsoft-Windows-Sysmon/Operational"` must find **nothing**.

If the data view finds no index, look at `docker logs --tail 50 sentinel-logstash` and at the newest file in `winlogbeat-9.5.2\logs`.

## 4. Verify

```powershell
powershell -ExecutionPolicy Bypass -File "D:\Sentinel_AI_Project\verify_all_phases.ps1"
```

Must show `FAIL=0`. Write down the size of one full day's `sentinel-sysmon-*` index (Stack Management > Index Management). If it is too much for this
PC, `NetworkConnect` in `sentinel-sysmon.xml` is the first place to filter; run the script again to load a changed config.

## 5. Undo

PowerShell as administrator:

```powershell
powershell -ExecutionPolicy Bypass -File "D:\Sentinel_AI_Project\scripts\enable_sysmon.ps1" -Remove
```

This takes the channel out of Winlogbeat and uninstalls Sysmon. Stored `sentinel-sysmon-*` data is kept. The Logstash route does nothing without
Sysmon and can stay. If Logstash itself does not start after step 2, put back the old file and restart it:

```powershell
cd D:\Sentinel_AI_Project
git checkout main -- "phase-1/Sentinel AI/logstash/pipelines/logstash.conf"
docker restart sentinel-logstash
```

## Windows version

This PC runs Windows 11 23H2 (build 22631), so the script uses the standalone Sysmon download. Newer Windows 11 versions have Sysmon as an optional
feature. The two cannot be installed together: before switching that feature on, run the undo step.
