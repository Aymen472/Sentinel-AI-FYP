# Windows Log Collection Guide

This setup uses Winlogbeat to continuously send selected Windows Event Logs to the Sentinel AI Logstash service.

## Logs collected

- Security
- System
- Application
- Windows PowerShell
- Sysmon (optional, separate index `sentinel-sysmon-*`; see `docs/SYSMON_RUNBOOK.md`)

The Logstash output index is:

```text
sentinel-windows-YYYY.MM.dd
```

## Install Winlogbeat

Download the Winlogbeat ZIP package from the official Elastic Downloads page. Use the same 9.5.x version family as the Elasticsearch, Logstash, and Kibana containers.

Extract it to:

```text
C:\Program Files\Winlogbeat
```

Copy `winlogbeat.yml.example` from this project to:

```text
C:\Program Files\Winlogbeat\winlogbeat.yml
```

Open PowerShell as Administrator and run:

```powershell
cd 'C:\Program Files\Winlogbeat'
.\winlogbeat.exe test config -e
```

Start Winlogbeat from the same Administrator PowerShell:

```powershell
.\winlogbeat.exe -e
```

Keep this window open during the first test. Winlogbeat should connect to Logstash on port 5044.

## Check Kibana

In Kibana, create a data view:

```text
sentinel-windows-*
```

Use `@timestamp` as the time field. Select a wide time range, then open Discover.

## Important note

Do not collect every possible Windows channel at first. Security, System, Application, and PowerShell provide a useful Phase 1 baseline without overwhelming the local Elasticsearch instance.
