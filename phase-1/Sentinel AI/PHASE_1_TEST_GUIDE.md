# Sentinel AI Phase 1 Test Guide

## 1. Create the local environment file

Copy `.env.example` to `.env` and replace all placeholder values with the credentials configured for your Elasticsearch and Kibana installation.

Do not commit `.env` to source control.

## 2. Start the stack

Run from this directory:

```powershell
docker compose up -d
docker compose ps
docker compose logs -f logstash
```

## 3. Check that authentication events are indexed

The Logstash file input reads `data/logs/auth.log`. The expected index pattern is:

```text
sentinel-auth-YYYY.MM.dd
```

Open Kibana at `https://localhost:5601`, create a data view named `sentinel-auth-*`, and select `@timestamp` as the time field. Kibana is HTTPS only: import `phase-1\Sentinel AI\elasticsearch\config\certs\kibana\elasticsearch-ca.pem` into the Windows Trusted Root Certification Authorities store to avoid the browser warning, and for command-line checks use `curl.exe --ssl-revoke-best-effort --cacert <that file> https://localhost:5601/api/status`.

## 4. Fields to verify

Open one event and confirm that these fields are present:

- `@timestamp`
- `event.category`
- `event.dataset`
- `event.action`
- `event.outcome`
- `user.name`
- `source.ip`

## 5. Test a new event

Append one new JSON line to `data/logs/auth.log`, wait a few seconds, and confirm that it appears in Kibana.

## 6. If events do not appear

Check the following:

```powershell
docker compose logs logstash
docker compose logs elasticsearch
docker compose ps
```

Common causes are incorrect credentials, missing certificates, an invalid `.env` file, or an existing Logstash sincedb position. For a fresh test, stop the stack and remove only the Logstash container, then start it again. Do not delete the Elasticsearch data directory.
