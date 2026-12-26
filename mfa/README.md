# Sentinel-AI MFA gateway (L5): Authelia TOTP + Caddy

Web access to the SOC dashboard and Kibana now needs a password **and** a 6-digit code from an authenticator app.

| URL | What it is | Protection |
|---|---|---|
| `https://soc.sentinel.lab` | Unified SOC dashboard (8080) | Authelia: password + TOTP |
| `https://kibana.sentinel.lab` | Kibana (5601) | Authelia: password + TOTP, then Kibana's own login |
| `https://auth.sentinel.lab` | Authelia login portal | |

How it is set up:

- Only the proxy (`sentinel-mfa-proxy`) publishes a port, `443`.
- The proxy's certificate is signed by the existing Sentinel CA (`make_proxy_cert.py`), so no new CA is involved. Import `elasticsearch-ca.pem` into the Windows *Trusted Root* store if you haven't already, to avoid browser warnings.
- Authelia's policy is **deny by default**, with `two_factor` required for the two sites.
- Kibana is reached over CA-verified HTTPS inside Docker.
- Kibana (`5601`) and the dashboard (`8080`) are now published on **127.0.0.1 only**:
  - other machines can reach them only through the MFA proxy;
  - software running **on this PC** can still open `https://localhost:5601` and `http://127.0.0.1:8080` directly. This is deliberate: it is the break-glass path and keeps `verify_all_phases.ps1` working.

## One-time steps for you

1. **Hosts entries.** In an **Administrator** PowerShell:
   ```powershell
   powershell -ExecutionPolicy Bypass -File D:\Sentinel_AI_Project\mfa\add_hosts_entries.ps1
   ```
   This adds `127.0.0.1 auth.sentinel.lab soc.sentinel.lab kibana.sentinel.lab` after backing up the hosts file. `-Remove` undoes it.
2. **Create your account.** The script prompts for the password, which is never shown and must be at least 12 characters. Only an argon2id hash is stored, in `mfa\authelia\users_database.yml` (git-ignored).
   ```powershell
   cd D:\Sentinel_AI_Project
   .\phase-6\.venv-phase6\Scripts\python.exe mfa\manage_users.py add --user umair --name "Muhammad Umair" --email umair@sentinel.lab
   ```
3. **Enrol your authenticator app** (Microsoft Authenticator, Google Authenticator, Aegis or similar):
   1. Open `https://soc.sentinel.lab` and log in with your username and password.
   2. Choose **Register device** → *One-Time Password*.
   3. Authelia has no e-mail server here, so the identity-verification message is written to a file. Open `D:\Sentinel_AI_Project\mfa\data\authelia\notification.txt`, copy the code or link from the newest message, and paste it into the page.
   4. Scan the QR code with your app and enter the 6-digit code. From then on every login asks for it.
   5. Keep your phone's clock on automatic time; TOTP depends on it.

To lock yourself out of nothing: if you lose the phone, use the local break-glass URLs on this PC, then remove and re-create your user:

```powershell
.\phase-6\.venv-phase6\Scripts\python.exe mfa\manage_users.py remove --user umair
docker exec sentinel-authelia authelia storage user totp delete umair --config /config/configuration.yml
```

## Notes from deployment (2026-12-06)

- **Adding or removing a user restarts Authelia.** File-change watching does not work through Windows bind mounts, so `manage_users.py add` and `remove` restart `sentinel-authelia` themselves. This logs out anyone who is signed in.
- **A disabled placeholder account always exists.** Authelia will not start with an empty user list, so `users_database.yml` always contains the account `disabled-placeholder`. It is disabled, and its password is a random value nobody knows. It cannot be removed.
- **Automated test result: 14/14 PASS.** Evidence is in `phase-5/docs/evidence/PR.AA-03_mfa_web_access_test.json`.

## Re-running / maintenance

```powershell
cd D:\Sentinel_AI_Project
.\phase-2\sentinel-ai-ml\.venv-team\Scripts\python.exe mfa\make_proxy_cert.py   # new proxy cert (397 days)
.\phase-6\.venv-phase6\Scripts\python.exe mfa\init_secrets.py                    # keeps existing secrets
cd mfa; docker compose up -d                                                    # never use -v
cd ..; .\phase-2\sentinel-ai-ml\.venv-team\Scripts\python.exe mfa\test_mfa.py    # automated evidence test
```

`test_mfa.py` uses a throwaway user with a random password and deletes it afterwards. It proves four things:

- With no session, access is denied.
- With the password only, access is still denied.
- With password + TOTP, access is allowed.
- 5601, 8080, 9200 and 8002 are bound to 127.0.0.1 only.

Evidence is written to `phase-7\reports\mfa_web_access_test_<stamp>.json` and `phase-5\docs\evidence\PR.AA-03_mfa_web_access_test.json`.

## Honest scope

This covers **web access** to the dashboard and Kibana. It does **not** cover:

- the Elasticsearch API on 9200, which is reachable from this PC only and uses passwords and service accounts;
- Windows logon;
- the Phase 5 API on 8002, which is reachable from this PC only and has no login;
- local software on this PC, which can use the loopback ports.

`PR.AA-03` is therefore recorded as **Partially compliant**, not Compliant.

Files containing secrets are all git-ignored: `secrets/`, `certs/`, `data/` and `authelia/users_database.yml`.
