# Sentinel-AI Setup Guide for Group Members

**How to run Sentinel-AI on your own Windows PC, step by step**

Version 1.1 · 24 December 2026 (v11j live network model, scheduled tasks) · Repository: `github.com/Aymen472/Sentinel-AI-FYP` (branch `main`)

---

## How to use this guide

- Follow the parts **in order**. Each part ends with a check that tells you whether it worked. Do not move on until the check passes.
- Every grey box is a command. Copy it into **Windows PowerShell** and press Enter. Do not type the `PS C:\>` prompt itself.
- Copy commands from `SETUP_GUIDE.md` (in the project root or on GitHub), not from the PDF. The PDF wraps long lines, and a wrapped line can break a command.
- Some steps say **(Administrator)**. For those, open the Start menu, type `PowerShell`, right-click **Windows PowerShell** and choose **Run as administrator**.
- This guide uses Windows PowerShell 5.1 (the one built into Windows). In it, use `;` to join commands, not `&&`.
- The whole setup takes about **3 to 5 hours** the first time, mostly downloads.

> **Honest status of this guide.** It was written from the real project files (compose files, scripts, `.env.example`, `verify_all_phases.ps1`). The certificate and TLS steps in Part 6 were tested on 16 December 2026 in clean Elasticsearch 9.5.2 and Logstash 9.5.2 containers: Elasticsearch answered over CA-verified HTTPS, rejected unauthenticated calls with `401`, accepted the new `kibana_system` password, and the Logstash Beats port passed a CA-verified TLS handshake on `127.0.0.1`. A complete install on a second Windows PC has not been done yet. If a step fails, write down the exact error and tell the project owner.

### The golden rules (read these first)

1. **Never share or commit secrets.** That means `.env` files, `*.p12`, `*.key`, `*.pem`, `*.crt`, `mfa\secrets\` and `phase-6\config\analysts.json`. They are already in `.gitignore`. Never paste them into WhatsApp, email or GitHub.
2. **Never run `docker compose down -v`** and never delete `phase-1\Sentinel AI\elasticsearch\data\`. The `-v` flag destroys all stored alerts.
3. **Never retrain, edit or overwrite the frozen models** (`phase-2\sentinel-ai-ml\runs\cicids_hybrid_v4\`, `phase-2\sentinel-ai-ml\models\`, `phase-4\models\insider_model_bundle.pkl`, `phase-4\models\model_manifest.json`). Their SHA-256 hashes are checked by the verification script.
4. **Never turn off TLS or certificate checks** (no `verify=False`, no `curl -k`). If a certificate error appears, fix the certificate.
5. **Numbers on your PC will be different** from the owner's PC (alert counts, compliance score, posture score). Only quote numbers from the official reports in the repository, not from your own test install.

---

## Part 0 – What you will end up with

| Service | Port | Address on your PC |
|---|---|---|
| Elasticsearch (data store) | 9200 | `https://127.0.0.1:9200` |
| Logstash (log intake, TLS) | 5044 | used by Winlogbeat |
| Kibana (SIEM user interface) | 5601 | `https://localhost:5601` |
| Phase 3 ML inference API | 8000 | `http://127.0.0.1:8000/health` |
| Phase 3 live flow receiver | 8001 | `http://127.0.0.1:8001/health` |
| Phase 5 compliance API | 8002 | `http://127.0.0.1:8002/report` |
| Phase 6 SOC dashboard | 8080 | `http://127.0.0.1:8080` |
| Ollama local LLM (optional) | 11434 | `http://127.0.0.1:11434` |
| MFA proxy (optional) | 443 | `https://soc.sentinel.lab` |

Five Docker containers must be healthy for verification: `sentinel-elasticsearch`, `sentinel-logstash`, `sentinel-kibana`, `sentinel-compliance` and `sentinel-dashboard`.

### PC requirements

| Item | Minimum | Notes |
|---|---|---|
| Windows | Windows 10 22H2 or Windows 11, 64-bit | Pro or Home both work with Docker Desktop (WSL 2) |
| RAM | **16 GB** | Elasticsearch alone uses a 2 GB heap; with ELK + Docker the owner's 16 GB laptop runs at about 96% |
| Free disk | 40 GB (more if you download datasets) | Docker images about 4 GB, Python environments about 3 GB, Ollama model about 1 GB |
| CPU | Any 64-bit CPU with virtualization enabled in BIOS | No GPU needed |
| Internet | Needed for installs and downloads | |

**Recommended folder:** `D:\Sentinel_AI_Project`. Several scripts and the Winlogbeat configuration contain this exact path. If you have no `D:` drive, see "Using a different folder" in Part 3.

---

## Part 1 – Steps for the project owner (Aymen472) only

Group members can skip to Part 2.

### 1.1 Add a group member as a collaborator on GitHub

1. Sign in to GitHub and open `https://github.com/Aymen472/Sentinel-AI-FYP`.
2. Click **Settings** (top bar of the repository).
3. In the left menu click **Collaborators** (under "Access"). GitHub may ask for your password or 2FA code.
4. Click **Add people**, type the member's GitHub username or email, select them, and click **Add … to this repository**.
5. The member gets an email and a GitHub notification. They must click **Accept invitation** (or open `https://github.com/Aymen472/Sentinel-AI-FYP/invitations`). The invitation expires after 7 days.
6. On a personal (non-organisation) repository a collaborator gets read and write access. If you want members to work safely, ask them to push to their own branch and open a pull request, and protect `main` under **Settings → Branches → Add branch protection rule** (tick "Require a pull request before merging").

To remove someone later: **Settings → Collaborators → Remove**.

### 1.2 Share the frozen model pack (privately)

The trained models and the development CSV are **not in GitHub** (they are git-ignored because of size). Phase 3 and the verification script need them. Create one zip on your PC and share it privately (for example a Google Drive link restricted to group members, or a USB drive). The pack contains no passwords or keys.

```powershell
cd D:\Sentinel_AI_Project
tar -a -c -f "$env:USERPROFILE\Desktop\sentinel_model_pack.zip" phase-2/sentinel-ai-ml/runs/cicids_hybrid_v4/models phase-2/sentinel-ai-ml/models phase-2/sentinel-ai-ml/data/cicids_dev.csv phase-2/sentinel-ai-ml/runs/cicids_v11j_live/bundle_all
Get-Item "$env:USERPROFILE\Desktop\sentinel_model_pack.zip" | Select-Object Name, Length
```

Expected size: roughly 660 MB (models folder about 563 MB, v4 models about 9 MB, `cicids_dev.csv` about 62 MB, v11j bundle about 25 MB).

The **v11j bundle** (`runs\cicids_v11j_live\bundle_all`) is the model that decides live network alerts since 23 December 2026; frozen v4 is kept as the second opinion. Only its small `.json` files are in GitHub. Without the `.pkl` and `.keras` files from the pack, Phase 3 still starts, but every live flow silently falls back to v4 (Part 7.2 shows how to check). `tar.exe` is built into Windows 10 and 11 and keeps the folder structure. Do **not** use `Compress-Archive`, because it flattens folders.

Never put `.env`, certificates, `mfa\` secrets or `elasticsearch\data` into any zip you share.

---

## Part 2 – Install the tools

Install these in order. Restart the PC when an installer asks.

### 2.1 Git for Windows

1. Download from `https://git-scm.com/download/win` and install with the default options.
2. Git for Windows also installs **OpenSSL**, which Part 6 uses (`C:\Program Files\Git\usr\bin\openssl.exe`).
3. After install, open a **new** PowerShell and run:

```powershell
git --version
git config --global core.longpaths true
git config --global user.name "Your Name"
git config --global user.email "your-github-email@example.com"
Test-Path "C:\Program Files\Git\usr\bin\openssl.exe"
```

Check: a Git version prints and the last line says `True`.

### 2.2 Docker Desktop (with WSL 2)

1. Download Docker Desktop for Windows from `https://www.docker.com/products/docker-desktop/`.
2. Install it with **"Use WSL 2 instead of Hyper-V"** ticked. Restart when asked.
3. Open Docker Desktop and wait until the bottom-left says **Engine running**.
4. In Docker Desktop: **Settings → General → tick "Start Docker Desktop when you sign in to your computer"**. Without this, Docker does not start after a reboot and nothing works.

```powershell
docker --version
docker compose version
docker run --rm hello-world
```

Check: the last command prints "Hello from Docker!".

If Docker says virtualization is disabled, enable "Intel VT-x" or "AMD-V/SVM" in the BIOS, then run `wsl --install` in an Administrator PowerShell and restart.

### 2.3 Python 3.9.13 (64-bit) – exact version matters

The frozen models were saved with Python 3.9.13, `numpy 1.23.5`, `scikit-learn 1.6.1` and `tensorflow 2.10.1`. Newer Python versions cannot install TensorFlow 2.10 and may not load the models.

1. Download **Windows installer (64-bit)** from `https://www.python.org/downloads/release/python-3913/`.
2. In the installer tick **"Install launcher for all users (recommended)"**. You do not need to add Python to PATH. Click **Install Now**.

```powershell
py -3.9 --version
py -3.9 -c "import struct; print(struct.calcsize('P')*8, 'bit')"
```

Check: `Python 3.9.13` and `64 bit`.

### 2.4 Optional tools

- **Visual Studio Code** (`https://code.visualstudio.com/`) with the Python extension, for reading and editing code.
- **A TOTP authenticator app** (Microsoft Authenticator, Google Authenticator, Aegis, or KeePassXC) if you set up the optional MFA gateway in Part 14.

---

## Part 3 – Get the code from GitHub

You must have accepted the collaborator invitation first (Part 1.1).

```powershell
cd D:\
git clone https://github.com/Aymen472/Sentinel-AI-FYP.git Sentinel_AI_Project
cd D:\Sentinel_AI_Project
git checkout main
git log --oneline -3
```

The first time, Git opens a browser window to sign in to GitHub (Git Credential Manager). Sign in with the GitHub account the owner invited.

Check: the folder `D:\Sentinel_AI_Project` contains `phase-1` … `phase-7`, `mfa`, `policy-module`, `scripts`, `tests`, `README.md` and `verify_all_phases.ps1`.

To get the owner's newest changes later:

```powershell
cd D:\Sentinel_AI_Project
git pull
```

### Using a different folder (only if you have no D: drive)

Most Python code finds files relative to the project, but these files contain `D:\Sentinel_AI_Project` and must be edited to your path: the Winlogbeat config you create in Part 12, `phase-1\Sentinel AI\enable_beats_tls.ps1` (you do not need it on a fresh install), and the `-Root` option of the Ollama script (Part 11). Keep the folder name `phase-1\Sentinel AI` exactly as it is: Docker names the network `sentinelai_default` from it, and Phases 5 and 6 depend on that name.

---

## Part 4 – Add the frozen model pack and check its hashes

1. Get `sentinel_model_pack.zip` from the project owner (Part 1.2) and save it in your Downloads folder.
2. Extract it **into the project root** (it already contains the `phase-2/...` folders):

```powershell
cd D:\Sentinel_AI_Project
tar -x -f "$env:USERPROFILE\Downloads\sentinel_model_pack.zip" -C D:\Sentinel_AI_Project
```

**Step 3.** Check every frozen file against the pinned SHA-256 hashes in `phase-7\config\expected_hashes.json`:

```powershell
cd D:\Sentinel_AI_Project
$exp = (Get-Content phase-7\config\expected_hashes.json -Raw | ConvertFrom-Json).artifacts
foreach ($p in $exp.PSObject.Properties) {
  if (Test-Path $p.Name) {
    $h = (Get-FileHash -Algorithm SHA256 $p.Name).Hash.ToLower()
    if ($h -eq $p.Value) { "OK       $($p.Name)" } else { "MISMATCH $($p.Name)" }
  } else { "MISSING  $($p.Name)" }
}
Test-Path phase-2\sentinel-ai-ml\data\cicids_dev.csv
```

Check: all **7** lines say `OK` and the last line says `True`. The Phase 4 bundle comes from GitHub itself; the other six come from the pack.

If a line says `MISMATCH` or `MISSING`, download the pack again. **Never edit `expected_hashes.json` to make it pass.**

**Step 4.** Check the v11j bundle against its own hash list (`SHA256SUMS.json`, which comes from GitHub):

```powershell
cd D:\Sentinel_AI_Project\phase-2\sentinel-ai-ml\runs\cicids_v11j_live\bundle_all
$sums = Get-Content SHA256SUMS.json -Raw | ConvertFrom-Json
foreach ($p in $sums.PSObject.Properties) {
  if (Test-Path $p.Name) {
    $h = (Get-FileHash -Algorithm SHA256 $p.Name).Hash.ToLower()
    if ($h -eq $p.Value) { "OK       $($p.Name)" } else { "MISMATCH $($p.Name)" }
  } else { "MISSING  $($p.Name)" }
}
cd D:\Sentinel_AI_Project
```

Check: all **7** lines say `OK` (two DNN, two RF, two XGBoost files and `v11_config.json`).

---

## Part 5 – Create the Python environments

Each phase has its own virtual environment. They must have exactly these names, because the scripts look for them. Do not copy `.venv` folders from another PC; their paths are hard-wired to the original PC.

| Environment | Used by | Install from |
|---|---|---|
| `phase-2\sentinel-ai-ml\.venv-team` | Phase 2 and Phase 3 (TensorFlow, XGBoost) | `requirements-lock.txt` |
| `phase-4\.venv-phase4` | Phase 4 UEBA | `requirements-lock.txt` |
| `phase-5\.venv-phase5` | Phase 5 compliance | `requirements-lock.txt` |
| `phase-6\.venv-phase6` | Phase 6 tools, Phase 7 verification, helper scripts | `requirements-docker.txt` |

Run these one block at a time. Each `pip install` takes a few minutes (Phase 2 is the biggest, about 1.5 GB).

```powershell
cd D:\Sentinel_AI_Project\phase-2\sentinel-ai-ml
py -3.9 -m venv .venv-team
.\.venv-team\Scripts\python.exe -m pip install --upgrade pip
.\.venv-team\Scripts\python.exe -m pip install -r requirements-lock.txt
```

```powershell
cd D:\Sentinel_AI_Project\phase-4
py -3.9 -m venv .venv-phase4
.\.venv-phase4\Scripts\python.exe -m pip install --upgrade pip
.\.venv-phase4\Scripts\python.exe -m pip install -r requirements-lock.txt
```

```powershell
cd D:\Sentinel_AI_Project\phase-5
py -3.9 -m venv .venv-phase5
.\.venv-phase5\Scripts\python.exe -m pip install --upgrade pip
.\.venv-phase5\Scripts\python.exe -m pip install -r requirements-lock.txt
```

```powershell
cd D:\Sentinel_AI_Project\phase-6
py -3.9 -m venv .venv-phase6
.\.venv-phase6\Scripts\python.exe -m pip install --upgrade pip
.\.venv-phase6\Scripts\python.exe -m pip install -r requirements-docker.txt
```

Check (each must print versions with no error):

```powershell
cd D:\Sentinel_AI_Project
.\phase-2\sentinel-ai-ml\.venv-team\Scripts\python.exe -c "import numpy, sklearn, tensorflow, xgboost; print(numpy.__version__, sklearn.__version__, tensorflow.__version__, xgboost.__version__)"
.\phase-4\.venv-phase4\Scripts\python.exe -c "import sklearn, pandas; print(sklearn.__version__, pandas.__version__)"
.\phase-5\.venv-phase5\Scripts\python.exe -c "import yaml, pandas; print('phase5 ok')"
.\phase-6\.venv-phase6\Scripts\python.exe -c "import requests, matplotlib, pypdf, docx; print('phase6 ok')"
```

Expected first line: `1.23.5 1.6.1 2.10.1 2.1.4`.

Optional: run the offline unit tests (no Docker needed):

```powershell
cd D:\Sentinel_AI_Project
.\phase-6\.venv-phase6\Scripts\python.exe -m unittest discover -s tests -p "test_*.py"
```

---

## Part 6 – Phase 1: your own `.env`, certificates and the ELK stack

You will create **your own** passwords and **your own** certificate authority. Never ask for or copy the owner's `.env` or certificates.

### 6.1 Create your `.env` with strong random passwords

This writes three random secrets into `phase-1\Sentinel AI\.env` without showing them on screen. It refuses to run if a `.env` already exists.

```powershell
cd "D:\Sentinel_AI_Project\phase-1\Sentinel AI"
if (Test-Path .env) { throw ".env already exists - do not overwrite it" }
function New-Secret { $b = New-Object byte[] 24; [Security.Cryptography.RandomNumberGenerator]::Create().GetBytes($b); ([Convert]::ToBase64String($b)) -replace '[+/=]', 'x' }
@(
  "ELASTIC_PASSWORD=$(New-Secret)",
  "KIBANA_SYSTEM_PASSWORD=$(New-Secret)",
  "KIBANA_ENCRYPTION_KEY=$(New-Secret)$(New-Secret)"
) | Set-Content -Encoding Ascii .env
(Get-Content .env | ForEach-Object { ($_ -split '=')[0] }) -join ', '
```

Check: the last line prints only the names `ELASTIC_PASSWORD, KIBANA_SYSTEM_PASSWORD, KIBANA_ENCRYPTION_KEY`.

Why not just copy `.env.example`? Its service-account lines contain the placeholder text `generated-by-es_least_privilege.py`. The script in 6.6 only generates passwords for variables that are **missing**, so copying the example would turn that placeholder into a real password. Leave those lines out; the script adds them with random values.

To see your `elastic` password later (you need it to log in to Kibana), open the file privately with `notepad .env`. Do not screenshot or share it.

### 6.2 Create the certificates (your own private CA)

This uses Elastic's own `elasticsearch-certutil` from the same Elasticsearch 9.5.2 image the stack uses, plus OpenSSL from Git for Windows. It creates:

- a CA (`Elasticsearch HTTP CA`) in `extracted\ca\ca.p12` (also used later by the MFA proxy),
- `elasticsearch\http.p12` for Elasticsearch HTTPS (names `elasticsearch`, `sentinel-elasticsearch`, IP `127.0.0.1`),
- `kibana\kibana.crt` / `kibana.key` and `logstash\logstash.crt` / `logstash.key` (names `localhost`, the service names, `host.docker.internal`, IP `127.0.0.1`),
- four copies of the public CA certificate named `elasticsearch-ca.pem`.

Make sure Docker Desktop is running, then run this whole block in one PowerShell window:

```powershell
cd "D:\Sentinel_AI_Project\phase-1\Sentinel AI"
$certs = "$PWD\elasticsearch\config\certs"
$work  = "$certs\work"
if (Test-Path "$certs\elasticsearch\http.p12") { throw "Certificates already exist - stop here" }
New-Item -ItemType Directory -Force $work, "$certs\elasticsearch", "$certs\kibana", "$certs\logstash", "$certs\extracted\ca" | Out-Null
$img  = "docker.elastic.co/elasticsearch/elasticsearch:9.5.2"
$cu   = "/usr/share/elasticsearch/bin/elasticsearch-certutil"
$ossl = "C:\Program Files\Git\usr\bin\openssl.exe"

# 1) Certificate authority (valid 3 years)
docker run --rm -v "${work}:/work" --entrypoint $cu $img ca --silent --pem --days 1095 --ca-dn "CN=Elasticsearch HTTP CA" --out /work/ca.zip
Expand-Archive -Force "$work\ca.zip" $work

# 2) Server certificates for Elasticsearch, Kibana and Logstash
@"
instances:
  - name: elasticsearch
    dns: [elasticsearch, sentinel-elasticsearch]
    ip: [127.0.0.1]
  - name: kibana
    dns: [localhost, kibana, sentinel-kibana, host.docker.internal]
    ip: [127.0.0.1]
  - name: logstash
    dns: [localhost, logstash, sentinel-logstash, host.docker.internal]
    ip: [127.0.0.1]
"@ | Set-Content -Encoding Ascii "$work\instances.yml"
docker run --rm -v "${work}:/work" --entrypoint $cu $img cert --silent --pem --ca-cert /work/ca/ca.crt --ca-key /work/ca/ca.key --in /work/instances.yml --days 1095 --out /work/certs.zip
Expand-Archive -Force "$work\certs.zip" $work

# 3) Convert to the formats the stack expects
& $ossl pkcs12 -export -in "$work\elasticsearch\elasticsearch.crt" -inkey "$work\elasticsearch\elasticsearch.key" -certfile "$work\ca\ca.crt" -name http -out "$certs\elasticsearch\http.p12" -passout pass:
& $ossl pkcs8 -topk8 -nocrypt -in "$work\logstash\logstash.key" -out "$certs\logstash\logstash.key"
& $ossl pkcs12 -export -in "$work\ca\ca.crt" -inkey "$work\ca\ca.key" -name ca -out "$certs\extracted\ca\ca.p12" -passout pass:

# 4) Put the files where docker-compose.yml expects them
Copy-Item "$work\kibana\kibana.crt", "$work\kibana\kibana.key" "$certs\kibana\"
Copy-Item "$work\logstash\logstash.crt" "$certs\logstash\"
foreach ($d in "$certs\elasticsearch", "$certs\kibana", "$certs\logstash", "$PWD\logstash\pipelines") {
  Copy-Item "$work\ca\ca.crt" "$d\elasticsearch-ca.pem"
}

# 5) Remove the working folder (it holds a copy of the CA private key)
Remove-Item -Recurse -Force $work
Get-ChildItem -Recurse $certs | Where-Object { -not $_.PSIsContainer } | Select-Object -ExpandProperty FullName
```

Check: the list shows these 10 files (plus any `sample-*.yml` / `README.txt` files that came from Git):

```text
...\certs\elasticsearch\elasticsearch-ca.pem
...\certs\elasticsearch\http.p12
...\certs\extracted\ca\ca.p12
...\certs\kibana\elasticsearch-ca.pem
...\certs\kibana\kibana.crt
...\certs\kibana\kibana.key
...\certs\logstash\elasticsearch-ca.pem
...\certs\logstash\logstash.crt
...\certs\logstash\logstash.key
...\logstash\pipelines\elasticsearch-ca.pem   (this one is in phase-1\Sentinel AI\logstash\pipelines)
```

Important details:

- Run 6.2 **before** any `docker compose up`. If Docker starts first, it creates an empty *folder* called `http.p12`, and Elasticsearch fails. Fix: `docker compose down` (without `-v`), delete that empty folder, run 6.2 again.
- The Elasticsearch certificate does **not** include `localhost`. Always use `https://127.0.0.1:9200`, never `https://localhost:9200`.
- `git status` must not show any of these files. They are covered by `*.p12`, `*.key`, `*.pem` and `*.crt` in `.gitignore`.

### 6.3 Trust your CA in Windows

So that the browser and PowerShell trust `https://localhost:5601` and `https://127.0.0.1:9200`:

```powershell
cd "D:\Sentinel_AI_Project\phase-1\Sentinel AI"
Import-Certificate -FilePath ".\elasticsearch\config\certs\kibana\elasticsearch-ca.pem" -CertStoreLocation Cert:\CurrentUser\Root
```

Windows shows a security warning asking whether to install a certificate from "Elasticsearch HTTP CA". Click **Yes**. This is your own CA, made on your PC a minute ago.

### 6.4 Start Elasticsearch, Logstash and Kibana

```powershell
cd "D:\Sentinel_AI_Project\phase-1\Sentinel AI"
docker compose config --quiet
docker compose up -d
```

The first run downloads about 3 GB of images. Then wait until Elasticsearch is healthy (2 to 5 minutes):

```powershell
docker ps --format "table {{.Names}}\t{{.Status}}"
```

Repeat the command every minute until `sentinel-elasticsearch` says `(healthy)`. Logstash also becomes healthy. Kibana keeps restarting or stays unhealthy until 6.5 is done; that is expected.

### 6.5 Set the `kibana_system` password inside Elasticsearch

The `KIBANA_SYSTEM_PASSWORD` in `.env` is only what Kibana *sends*. Elasticsearch must be told the same password once. This reads both values from `.env` and prints nothing secret:

```powershell
cd "D:\Sentinel_AI_Project\phase-1\Sentinel AI"
[Net.ServicePointManager]::SecurityProtocol = [Net.SecurityProtocolType]::Tls12
$envMap = @{}
Get-Content .env | Where-Object { $_ -match '^\s*([^#=]+)=(.*)$' } | ForEach-Object { $envMap[$Matches[1].Trim()] = $Matches[2].Trim() }
$basic = [Convert]::ToBase64String([Text.Encoding]::ASCII.GetBytes("elastic:" + $envMap.ELASTIC_PASSWORD))
$body = @{ password = $envMap.KIBANA_SYSTEM_PASSWORD } | ConvertTo-Json
Invoke-RestMethod -Method Post -Uri "https://127.0.0.1:9200/_security/user/kibana_system/_password" -Headers @{ Authorization = "Basic $basic" } -ContentType "application/json" -Body $body
```

Check: the command returns an empty result with no red error. Within about 2 minutes `docker ps` shows `sentinel-kibana ... (healthy)`.

Then open `https://localhost:5601` in Edge or Chrome and log in as user **`elastic`** with the `ELASTIC_PASSWORD` from your `.env`. There should be no certificate warning (because of 6.3).

### 6.6 Create the least-privilege service accounts

Each component gets its own Elasticsearch account instead of the `elastic` superuser. The script generates random passwords and appends them to your `.env` (it prints account and role names only):

```powershell
cd D:\Sentinel_AI_Project
.\phase-6\.venv-phase6\Scripts\python.exe scripts\es_least_privilege.py
.\phase-6\.venv-phase6\Scripts\python.exe scripts\make_service_env.py
cd "D:\Sentinel_AI_Project\phase-1\Sentinel AI"
docker compose up -d
```

- `es_least_privilege.py` creates 6 accounts: `sentinel_logstash_writer`, `sentinel_ml_writer`, `sentinel_ueba_writer`, `sentinel_compliance`, `sentinel_dashboard_reader`, `sentinel_report_writer`.
- `make_service_env.py` writes `phase-5\.env.compliance` and `phase-6\.env.dashboard`, which contain only those services' own accounts.
- The final `docker compose up -d` recreates Logstash so it uses its new account.

Optional check:

```powershell
cd D:\Sentinel_AI_Project
.\phase-6\.venv-phase6\Scripts\python.exe scripts\test_least_privilege.py
```

Expected: PASS for all 6 accounts, and a dashboard write attempt refused with `403`.

### 6.7 Quick Logstash test with a sample login event

```powershell
cd "D:\Sentinel_AI_Project\phase-1\Sentinel AI"
New-Item -ItemType Directory -Force .\data\logs | Out-Null
$event = @{ timestamp = (Get-Date).ToUniversalTime().ToString("o"); username = "test-user"; source_ip = "192.0.2.10"; action = "login"; status = "success" } | ConvertTo-Json -Compress
Add-Content -LiteralPath .\data\logs\auth.log -Value $event
```

In Kibana: **Stack Management → Data Views → Create data view**, name `sentinel-auth-*`, timestamp field `@timestamp`. Then open **Discover**, choose **Last 15 minutes** and search `user.name : "test-user"`. One event should appear.

Create the other data views the same way (all with `@timestamp`): `sentinel-windows-*`, `sentinel-ml-alerts`, `sentinel-insider-alerts`, `sentinel-compliance-controls`, `sentinel-compliance-summary`. Some will only show data after the later parts.

---

## Part 7 – Phase 3: ML network intrusion detection

### 7.1 One-shot end-to-end replay test

This sends 20 sample flows (10 benign, 10 attack) from `cicids_dev.csv` through the frozen v4 hybrid model and into Elasticsearch:

```powershell
cd D:\Sentinel_AI_Project
.\phase-2\sentinel-ai-ml\.venv-team\Scripts\python.exe phase-3\sentinel-ai-inference\replay_e2e_test.py --standalone --count 20
```

Check: the output ends without a traceback and reports the flows scored and indexed. The documented reference result on the owner's PC is 10/10 benign and 10/10 attack correct.

### 7.2 Keep the inference services running (optional)

```powershell
cd D:\Sentinel_AI_Project\phase-3\sentinel-ai-inference
.\start_phase3.ps1
Invoke-RestMethod http://127.0.0.1:8000/health
Invoke-RestMethod http://127.0.0.1:8001/health
```

Check: `/health` on port 8000 shows `status : ready` and 79 features. Two Python windows stay open; closing them stops the services.

**Check that v11j really decides live alerts:**

```powershell
$h = Invoke-RestMethod http://127.0.0.1:8000/health
$h.network_decider | Format-List decider, note
$h.v11_shadow | Format-List
```

Check: `decider` is `v11m_combo` (or `v11j` if you chose it) and `note` is empty, and `v11_shadow` does **not** say `loaded : False`. If `note` says "v11 bundle not loaded ... every flow falls back to v4", the v11j files from the pack are missing or in the wrong folder: repeat Part 4 Step 4, then close the two Phase 3 windows and run `.\start_phase3.ps1` again.

- Replay and test flows (like Part 7.1) are always decided by v4 on purpose, because they test the frozen v4 contract. Live flows go to v11j.
- Since 2026-12-26 the default decider is `v11m_combo` (v11m + beacon v2 + host escalation; thresholds set on the owner's network). If its files (`runs\cicids_v11m_live\bundle_monthu_multi`, `runs\beacon_v2`) are not in your pack, `/health` shows a note and flows are decided by v11j (`decided_by = v11j_fallback`).
- To choose the decider: set `$env:SENTINEL_NETWORK_DECIDER = "v11j"` (or `"v4"`) in the PowerShell window before `.\start_phase3.ps1`.
- Honest limit: v11j's threshold was calibrated on Java CICFlowMeter flows of the CICIDS2017 Monday capture. Thresholds do not carry over perfectly to other networks, so alert rates on your Wi-Fi can differ from the owner's PC.

Known limit (do not hide it): the live Wi-Fi CICFlowMeter path is not numerically equal to the training features, so the verification script shows a **WARN** for "Live Wi-Fi Exporter Compatibility Gate". That WARN is expected.

---

## Part 8 – Phase 4: insider-threat UEBA

```powershell
cd D:\Sentinel_AI_Project\phase-4
.\.venv-phase4\Scripts\python.exe .\src\run_elk_pipeline.py --mode health
.\.venv-phase4\Scripts\python.exe .\src\run_elk_pipeline.py --mode batch --dry-run
.\.venv-phase4\Scripts\python.exe .\src\run_elk_pipeline.py --mode batch
```

- `--mode health` checks the Elasticsearch connection.
- `--mode batch --dry-run` must report exactly **30 scored, 14 alerts**. This number is fixed by the frozen model and the test sample in Git; if you get anything else, stop and tell the owner.
- `--mode batch` (without `--dry-run`) writes those alerts into the `sentinel-insider-alerts` index, which the dashboard and the verification script need.

---

## Part 9 – Phase 5: NIST CSF 2.0 / ISO 27001:2022 compliance audit

```powershell
cd D:\Sentinel_AI_Project\phase-5
.\.venv-phase5\Scripts\python.exe .\src\run_compliance_audit.py --push-es
docker compose up -d --build
Invoke-RestMethod http://127.0.0.1:8002/health
```

Then open `http://127.0.0.1:8002/report` in the browser.

Your compliance percentage **will differ** from the project's official figure. Many controls depend on manual evidence files and on settings that exist only on the owner's PC (for example the MFA gateway). This is correct behaviour, not a bug. The tool is an automated readiness check, not an official NIST or ISO certification.

---

## Part 10 – Phase 6: Unified SOC dashboard

```powershell
cd D:\Sentinel_AI_Project\phase-6
.\.venv-phase6\Scripts\python.exe .\src\generate_executive_report.py --push-es
.\.venv-phase6\Scripts\python.exe .\src\provision_kibana_dashboard.py
docker compose up -d --build
Invoke-RestMethod http://127.0.0.1:8080/health
```

Open:

- `http://127.0.0.1:8080` – unified SOC dashboard (posture score, alerts, MITRE ATT&CK, compliance, AI tabs)
- `http://127.0.0.1:8080/report/pdf` – executive PDF report
- `https://localhost:5601/app/dashboards#/view/sentinel-ai-unified-executive-v1` – Kibana unified dashboard

### 10.1 Create your analyst token (needed to triage alerts)

```powershell
cd D:\Sentinel_AI_Project
.\phase-6\.venv-phase6\Scripts\python.exe scripts\create_analyst_token.py --name "Your Name"
```

The token is printed **once**. Save it in a password manager. The dashboard asks for it the first time you acknowledge or close an alert. Only a salted hash is stored (`phase-6\config\analysts.json`, git-ignored). `--list` shows analysts and `--revoke <token_id>` disables one.

---

## Part 11 – AI features: local LLM (Ollama) and, optionally, Google Gemini

The alert explainer and the AI section of the PDF report use a **local** model through Ollama, so their data stays on the PC. **Ask Sentinel** and the **Investigate** button use Google Gemini when a key is set (11.2) and the local tools otherwise. Without Ollama and without a key the rest of the system still works.

### 11.1 Local model

```powershell
cd D:\Sentinel_AI_Project
powershell -ExecutionPolicy Bypass -File scripts\setup_ollama.ps1
```

- It downloads the official Ollama installer, checks its digital signature, installs it silently, keeps models in `D:\ollama\models` and pulls the model **`qwen2.5:1.5b`** (about 1 GB). The download is resumable; just run it again if it stops.
- No `D:` drive? Use `-Root C:\ollama`.

Check:

```powershell
Invoke-RestMethod http://127.0.0.1:11434/api/tags | Select-Object -ExpandProperty models | Select-Object name
```

Expected: `qwen2.5:1.5b`. The dashboard container reaches it through `host.docker.internal:11434`. On a CPU-only laptop one explanation takes roughly 30 to 60 seconds; that is normal.

### 11.2 Gemini for Ask Sentinel and Investigate (optional, free tier, needs internet)

1. Sign in at `https://aistudio.google.com/apikey` with a Google account and choose **Create API key**. Leave billing off to stay on the free tier.
2. Copy the key, run the script below in your own PowerShell window and press Enter: it takes the key from the clipboard (you can also right-click to paste it at the hidden prompt). It checks the key with Google, saves it in `phase-6\.env.gemini` (git-ignored) and restarts only the dashboard.

```powershell
powershell -ExecutionPolicy Bypass -File D:\Sentinel_AI_Project\scripts\set_gemini_key.ps1
```

- **Key expired or replaced:** create a new one on the same page and run the same script again. It overwrites the old key. With a bad key the dashboard says so and the local assistant answers.
- **By hand:** the file `phase-6\.env.gemini` holds one line, `GEMINI_API_KEY=your-key`. After editing it, run `docker compose up -d --no-deps sentinel-dashboard` in `phase-6`. Never commit the file or send the key to anyone.
- **What is sent to Google:** the question, the last few chat turns, the alert being investigated and the text results of the read-only lookups. Account names, host names, IP addresses, e-mail addresses and SIDs are replaced by placeholders first. Raw events, command lines and credentials are not sent. Google's pricing page says that free-tier data may be used to improve its products. Masking lowers the exposure; it is not a guarantee of anonymity.
- **Limits:** Google sets the free limits per project and model; see yours at `https://aistudio.google.com/rate-limit`. One question uses 2 to 6 calls. When `gemini-3.8-flash` is used up, overloaded or slower than 20 seconds, `gemini-3.5-flash-lite` answers (and stays in use for 10 minutes); if that fails too, the local assistant answers. The dashboard itself stops at 150 questions a day (`SENTINEL_CLAUDE_DAILY_QUESTIONS`).
- **Other model:** `SENTINEL_GEMINI_MODEL`. **Never use the cloud:** `SENTINEL_CHAT_PROVIDER=local`. **Remove the key:** add `-Remove` to the script.
- **Claude instead of Gemini (paid):** `scripts\set_claude_key.ps1` with a key from `https://platform.claude.com`, and `SENTINEL_CHAT_PROVIDER=claude` if a Gemini key is also set.

---

## Part 12 – Winlogbeat: live Windows logs from your PC (Administrator)

Winlogbeat sends your PC's Security, System, Application and PowerShell event logs to Logstash over TLS. Phase 4 then scores them live, and the verification check "Live Local CNI Host Connected (your PC name)" needs this.

### 12.1 Download and place Winlogbeat 9.5.2

1. Download `https://artifacts.elastic.co/downloads/beats/winlogbeat/winlogbeat-9.5.2-windows-x86_64.zip` (the version must match the stack: 9.5.2).
2. Extract and rename the folder so the program ends up at `D:\Sentinel_AI_Project\phase-1\Sentinel AI\winlogbeat-9.5.2\winlogbeat.exe`:

```powershell
cd "D:\Sentinel_AI_Project\phase-1\Sentinel AI"
Expand-Archive "$env:USERPROFILE\Downloads\winlogbeat-9.5.2-windows-x86_64.zip" -DestinationPath .
Rename-Item .\winlogbeat-9.5.2-windows-x86_64 winlogbeat-9.5.2
Test-Path ".\winlogbeat-9.5.2\winlogbeat.exe"
```

This folder is git-ignored (`winlogbeat-*/`), so it never goes to GitHub.

### 12.2 Write the two config files

`winlogbeat.yml` (used by the Windows service, includes the Security log) and `winlogbeat-standard.yml` (non-admin fallback used by `start_live_cni_agent.ps1`, no Security log):

```powershell
cd "D:\Sentinel_AI_Project\phase-1\Sentinel AI\winlogbeat-9.5.2"
$base = "D:/Sentinel_AI_Project/phase-1/Sentinel AI"
$out = @"
output.logstash:
  hosts: ["127.0.0.1:5044"]
  ssl.enabled: true
  ssl.certificate_authorities: ["$base/elasticsearch/config/certs/logstash/elasticsearch-ca.pem"]
  ssl.verification_mode: full
path.data: "$base/winlogbeat-9.5.2/data"
logging.to_files: true
logging.files:
  path: "$base/winlogbeat-9.5.2/logs"
logging.level: info
"@
$security = @"
winlogbeat.event_logs:
  - name: Security
    ignore_older: 48h

"@
$others = @"
  - name: System
    ignore_older: 48h
  - name: Application
    ignore_older: 48h
  - name: Windows PowerShell
    ignore_older: 48h

"@
($security + $others + $out) | Set-Content -Encoding Ascii winlogbeat.yml
("winlogbeat.event_logs:`n" + $others + $out) | Set-Content -Encoding Ascii winlogbeat-standard.yml
.\winlogbeat.exe test config -c .\winlogbeat.yml --path.home .
.\winlogbeat.exe test output -c .\winlogbeat.yml --path.home .
```

Check: `Config OK`, and the output test shows `TLS... OK` and `talk to server... OK`. If you used another folder than `D:\Sentinel_AI_Project`, change `$base` first.

### 12.3 Install and start the Winlogbeat Windows service (Administrator)

Open **PowerShell as Administrator**:

```powershell
cd "D:\Sentinel_AI_Project\phase-1\Sentinel AI\winlogbeat-9.5.2"
powershell -ExecutionPolicy Bypass -File .\install-service-winlogbeat.ps1
Start-Service winlogbeat
Get-Service winlogbeat
```

Check: `Status Running`. The service starts automatically (delayed) after every reboot. After a few minutes Kibana's `sentinel-windows-*` data view shows your PC's events.

### 12.4 Score your live Windows events (Phase 4) and refresh the dashboard

```powershell
cd D:\Sentinel_AI_Project
powershell -ExecutionPolicy Bypass -File .\start_live_cni_agent.ps1 -Once
```

Without `-Once` it repeats every 30 seconds until you press Ctrl+C. Stop it any time with `stop_live_cni_agent.ps1`.

Note: on a normal Windows PC four Phase 4 features (database and file activity) have no source, so they are filled with global normal means. This is a documented limitation.

### 12.5 Scheduled tasks (optional, normal PowerShell, no Administrator)

The owner's PC runs five Windows scheduled tasks. Each runs as your own account with limited rights, only while you are logged on. Register the ones you need, from a **normal** PowerShell window:

| Task | What it does | Needs first |
|---|---|---|
| Sentinel-AI Live Insider Scoring | Every 10 min: scores new Windows events with the frozen Phase 4 model, writes `sentinel-insider-alerts` | Parts 8 and 12 |
| Sentinel-AI Policy Evidence | Daily 07:30: read-only snapshot of Windows security settings (password policy, Defender, BitLocker state, patches) for Phase 5 | Part 9 |
| Sentinel-AI Daily Backup | Daily 13:00, retried hourly until it works: Elasticsearch snapshot, SHA-256 manifest, copy to OneDrive | Part 6, `.venv-phase6` (Part 5) |
| Sentinel-AI Weekly Restore Drill | Sunday 15:00: checks the backup and test-restores it under new index names | Same as Daily Backup |
| Sentinel-AI Weekly Vulnerability Scan | Saturday 14:00: Trivy scan of the running images and requirements files | Trivy (below) |

```powershell
cd D:\Sentinel_AI_Project
powershell -ExecutionPolicy Bypass -File scripts\register_live_insider_task.ps1
powershell -ExecutionPolicy Bypass -File scripts\register_backup_tasks.ps1
```

The Policy Evidence task has no register script; create it with:

```powershell
$a = New-ScheduledTaskAction -Execute "powershell.exe" -Argument '-NoProfile -NonInteractive -WindowStyle Hidden -ExecutionPolicy Bypass -File "D:\Sentinel_AI_Project\scripts\collect_windows_policy.ps1"'
$t = New-ScheduledTaskTrigger -Daily -At "07:30"
$p = New-ScheduledTaskPrincipal -UserId "$env:USERDOMAIN\$env:USERNAME" -LogonType Interactive -RunLevel Limited
$s = New-ScheduledTaskSettingsSet -StartWhenAvailable -AllowStartIfOnBatteries -DontStopIfGoingOnBatteries
Register-ScheduledTask -TaskName "Sentinel-AI Policy Evidence" -Action $a -Trigger $t -Principal $p -Settings $s -Force | Select-Object TaskName, State
```

For the vulnerability scan, first download `trivy_0.77.0_windows-64bit.zip` from `https://github.com/aquasecurity/trivy/releases/tag/v0.77.0` into `D:\Sentinel_AI_Project\tools\trivy\` (the `tools\` folder is git-ignored) and check it:

```powershell
cd D:\Sentinel_AI_Project\tools\trivy
(Get-FileHash -Algorithm SHA256 trivy_0.77.0_windows-64bit.zip).Hash.ToLower()
```

Continue only if it prints `a9edb7f1fa8cc1617368dc9012a949448f37e0649f3995028bf15d0915115ceb`. Then:

```powershell
Expand-Archive trivy_0.77.0_windows-64bit.zip -DestinationPath bin -Force
cd D:\Sentinel_AI_Project
powershell -ExecutionPolicy Bypass -File scripts\register_vuln_scan_task.ps1
```

Check all tasks (a `LastTaskResult` of `0` means the last run worked; a task that has not run yet shows another number):

```powershell
Get-ScheduledTask -TaskName "Sentinel-AI*" | ForEach-Object { $i = $_ | Get-ScheduledTaskInfo; [pscustomobject]@{ Task = $_.TaskName; State = $_.State; LastRun = $i.LastRunTime; LastTaskResult = $i.LastTaskResult } } | Format-Table -AutoSize
```

- The backup copies the snapshot to `%OneDrive%\Sentinel-AI-Backups`. Without OneDrive the local snapshot still works and the evidence file says the off-host copy was skipped.
- Remove a task with `Unregister-ScheduledTask -TaskName "<name>" -Confirm:$false`.
- These tasks keep running after a reboot, but a Windows **sign-out** stops them until you log on again.

---

## Part 13 – Verify everything (Phase 7)

When Parts 6 to 12 are done and all five containers are healthy:

```powershell
powershell -ExecutionPolicy Bypass -File "D:\Sentinel_AI_Project\verify_all_phases.ps1"
```

It waits up to 7 minutes for the stack, then runs 23 checks across all phases: containers, HTTPS and `401` enforcement, ports closed to the network, secret hygiene, SHA-256 hashes of the frozen and the live v11j model, the Phase 3 replay, v11j on recorded lab attacks, Phase 4 dry run (30/14) and manifest hash, Phase 5 endpoints, Phase 6 dashboard routes and Kibana dashboard, and the live local host check.

**Target result: `FAIL=0`.** On the owner's PC the result is `VERIFIED (FYP READY)` with **21 PASS, 2 WARN, 0 FAIL**. The two WARNs are calculated from saved measurements and are expected:

1. Phase 2 "Generalization to Unseen Attacks/Networks": the live model misses an unseen Botnet and is above 5% false alarms on another network.
2. Phase 3 "Flow Exporter vs Training Features": the flow exporter differs from the training features.

If the script exits with "No checks were run", the stack was not ready yet; wait a few minutes and run it again. The HTML and PDF scorecards are written to `phase-7\reports\`.

Do **not** commit your own `phase-7\reports\` or other generated report files from your PC; they would overwrite the official project evidence. Use `git status` before every commit.

---

## Part 14 – Optional: web MFA gateway (Authelia + Caddy)

Only needed if you want to demo password + TOTP login. Full details: `mfa\README.md`.

```powershell
# Administrator PowerShell: hosts entries for auth/soc/kibana.sentinel.lab
powershell -ExecutionPolicy Bypass -File D:\Sentinel_AI_Project\mfa\add_hosts_entries.ps1
```

```powershell
# Normal PowerShell
cd D:\Sentinel_AI_Project
.\phase-2\sentinel-ai-ml\.venv-team\Scripts\python.exe mfa\make_proxy_cert.py
.\phase-6\.venv-phase6\Scripts\python.exe mfa\init_secrets.py
cd mfa; docker compose up -d; cd ..
.\phase-6\.venv-phase6\Scripts\python.exe mfa\manage_users.py add --user yourname --name "Your Name" --email yourname@sentinel.lab
```

Then open `https://soc.sentinel.lab`, log in, choose **Register device → One-Time Password**, take the verification code from `mfa\data\authelia\notification.txt`, and scan the QR code with your authenticator app. `make_proxy_cert.py` signs the proxy certificate with the CA you made in Part 6.2.

---

## Part 15 – Daily start and clean shutdown

### Start (after a reboot)

1. Start Docker Desktop (automatic if you ticked the option in 2.2) and wait for **Engine running**.
2. The containers have `restart: unless-stopped`, so they come back by themselves. Check:

```powershell
docker ps --format "table {{.Names}}\t{{.Status}}"
```

**Step 3.** If they are not running:

```powershell
cd "D:\Sentinel_AI_Project\phase-1\Sentinel AI"; docker compose up -d
cd D:\Sentinel_AI_Project\phase-5; docker compose up -d
cd D:\Sentinel_AI_Project\phase-6; docker compose up -d
```

**Step 4.** Optional: `phase-3\sentinel-ai-inference\start_phase3.ps1` and `start_live_cni_agent.ps1`. Winlogbeat and Ollama start by themselves.

### Clean shutdown (never with `-v`)

```powershell
powershell -ExecutionPolicy Bypass -File "D:\Sentinel_AI_Project\stop_live_cni_agent.ps1"
cd D:\Sentinel_AI_Project\mfa; docker compose down
cd D:\Sentinel_AI_Project\phase-6; docker compose down
cd D:\Sentinel_AI_Project\phase-5; docker compose down
cd "D:\Sentinel_AI_Project\phase-1\Sentinel AI"; docker compose down
```

---

## Part 16 – Datasets (only for re-running research, not needed to run the system)

The running system needs only the model pack from Part 4. Download raw datasets only if you want to re-run Phase 2 or Phase 4 research scripts. They are large and git-ignored. Always keep them under the paths below and never overwrite the frozen models.

| Dataset | Used for | Where to get it | Put it in |
|---|---|---|---|
| CICIDS2017 (MachineLearningCVE CSVs, optional PCAPs) | Phase 2 training/evaluation, Phase 3 parity | Canadian Institute for Cybersecurity, University of New Brunswick: `https://www.unb.ca/cic/datasets/ids-2017.html` (free registration form) | `phase-2\sentinel-ai-ml\data\` (PCAPs in `data\cicids2017_pcap\`) |
| UNSW-NB15 | Phase 2 cross-dataset study | UNSW Canberra: `https://research.unsw.edu.au/projects/unsw-nb15-dataset` | `phase-2\sentinel-ai-ml\data\raw_unsw_north\` |
| CSE-CIC-IDS2018 | Phase 2 cross-year tests, Phase 3 parity | CIC / AWS open data: `https://www.unb.ca/cic/datasets/ids-2018.html` | `phase-2\sentinel-ai-ml\data\cse_cic_2018_*\` |
| CIC-DDoS2019 | Phase 2 external test (Portmap) | `https://www.unb.ca/cic/datasets/ddos-2019.html` | `phase-2\sentinel-ai-ml\data\external_ddos2019_*\` |
| SPEDIA 2025 (`logs_SPEDIA.csv`, 43 MB) | Phase 4 real-data benchmark | Zenodo record 15495572: `https://zenodo.org/records/15495572` | `phase-4\data\spedia\` |
| CERT Insider Threat r4.2 | Phase 4 external benchmark | CMU SEI / KiltHub (CC BY 4.0) | `phase-4\data\cert_r42\` |

Cite every dataset you use in reports. Keep the documented limitations exactly as they are written in `README.md` and `phase-7\FINAL_FYP_EVALUATION_AND_DEFENSE_REPORT.md`.

---

## Part 17 – Troubleshooting

| Problem | Likely cause | What to do |
|---|---|---|
| `docker: error during connect` / `cannot find the file specified` | Docker Desktop is not running | Start Docker Desktop and wait for **Engine running**. |
| `network sentinelai_default declared as external, but could not be found` | Phase 1 was not started, or the folder `Sentinel AI` was renamed | Start Phase 1 first (6.4). Keep the folder name `phase-1\Sentinel AI`. |
| Elasticsearch keeps restarting; logs mention `http.p12` is a directory | Docker started before the certificates existed | `docker compose down` (no `-v`), delete the empty `http.p12` folder, redo 6.2, then `docker compose up -d`. |
| Elasticsearch exits with code 137 | Not enough memory for Docker | Close other programs. If needed create `%UserProfile%\.wslconfig` with `[wsl2]` and `memory=8GB`, then run `wsl --shutdown` and restart Docker Desktop. |
| `401 Unauthorized` with the `elastic` user | Wrong password, or `.env` was changed after the first start | `ELASTIC_PASSWORD` is used only on the very first start. Put the original value back in `.env`. Never delete the data folder to "fix" it. |
| Kibana says "Kibana server is not ready yet" | `kibana_system` password not set or different from `.env` | Run 6.5 again, then `docker compose restart kibana`. |
| Browser shows a certificate warning on `https://localhost:5601` | CA not trusted in Windows | Run 6.3, then close and reopen the browser. |
| `x509: certificate is valid for ... not localhost` when calling port 9200 | The ES certificate has no `localhost` name | Use `https://127.0.0.1:9200`. |
| `winlogbeat test output` fails with a TLS error | Wrong CA path in `winlogbeat.yml`, or Logstash not healthy | Check `$base` in 12.2 and `docker ps`; check `docker logs sentinel-logstash`. |
| Logstash unhealthy; log says it cannot read the key | `logstash.key` not in PKCS#8 format | Redo step 3 of 6.2 (the `pkcs8 -topk8` line). |
| `pip install` fails on TensorFlow | Wrong Python version | Delete only that `.venv` folder and recreate it with `py -3.9`. Check `py -3.9 --version` shows 3.9.13 64-bit. |
| `ModuleNotFoundError` | Wrong Python environment | Use the exact `.venv` paths in Part 5. |
| "running scripts is disabled on this system" | PowerShell execution policy | Run scripts as `powershell -ExecutionPolicy Bypass -File <script>`. |
| `Phase 2 Python environment not found` | `.venv-team` missing or misnamed | Redo Part 5. |
| Hash `MISMATCH` in Part 4 or a Phase 2/4 hash FAIL in Phase 7 | Damaged or wrong model files | Re-extract the model pack. Never edit `expected_hashes.json`. |
| Phase 4 dry run is not 30 scored / 14 alerts | Different package versions or changed files | Recreate `.venv-phase4` from `requirements-lock.txt`; run `git status` to look for changed files. |
| "Live Local CNI Host Connected" FAIL | Winlogbeat not running or Phase 4 live scoring not run | Check `Get-Service winlogbeat`, then run `start_live_cni_agent.ps1 -Once`. |
| "Kibana Unified Executive Dashboard" FAIL | Kibana dashboard not provisioned | Run `provision_kibana_dashboard.py` (Part 10). |
| Verification says "No checks were run" (exit code 2) | Stack still starting | Wait 3 to 5 minutes and run it again. |
| A port is already in use (9200, 5601, 5044, 8000–8002, 8080, 443) | Another program uses it | Find it with `Get-NetTCPConnection -LocalPort 8080` and close that program. Do not change project ports. |
| Dashboard AI says "not enabled" | Ollama not running | Start "Ollama" from the Start menu, or run `ollama serve`; check with Part 11. |
| `git clone` returns `Repository not found` | Invitation not accepted, or wrong GitHub account | Accept the invitation (Part 1.1) and sign in with that account. |

When you ask for help, send: the part and step number, the exact command, and the full error text. **Never send `.env` contents, passwords, keys or tokens.**

---

## Part 18 – Working together on GitHub

- Before starting work: `git pull`.
- Make your own branch: `git checkout -b yourname-feature`.
- Check what you changed: `git status` and `git diff`. Commit only code and documentation you meant to change. Never commit `.env`, certificates, `.venv` folders, datasets, model files or your own generated reports.
- Push your branch: `git push -u origin yourname-feature`, then open a pull request on GitHub for the owner to review.
- Before any pull request: run the unit tests (Part 5) and, if you changed something in the running system, `verify_all_phases.ps1` must still show `FAIL=0`.

---

*End of guide. For architecture, results and limitations, read `README.md` and `phase-7\FINAL_FYP_EVALUATION_AND_DEFENSE_REPORT.md`.*
