# Module 4 insider-threat evaluation — stage A1 findings and plan (2026-12-12)

Separate evaluation only. The frozen Phase 4 models (`phase-4/models/*`) are not modified; the bundle SHA-256
was re-checked today and matches the manifest (`82c453fb…2eb2bd3a91`). `--mode batch --dry-run` (30 scored, 14 alerts)
is not touched by anything proposed here. Nothing has been downloaded or trained.

## A) CERT r4.2 (CMU synthetic insider benchmark)

**On disk:** `phase-4/data/cert_r42/` exists but is empty. No CERT data or answers are on this PC.

**Existing fetcher** `phase-4/src/download_cert_r42.py`: pulls only `logon.csv`, `device.csv`, the LDAP monthly files and
`answers.tar.bz2` from the gated Hugging Face mirror `nguynn/cert-insider-threat-datasets` (needs the user's
`HF_TOKEN` and accepting the dataset terms on their HF account). It extracts only `insiders.csv` and the r4.2 answer files,
with a path-traversal guard.

**Sizes (from the HF file listing, nothing downloaded):**

| File | Size | Needed for |
|---|---|---|
| logon.csv | 58.5 MB | login hour, sessions, PCs used, off-hours |
| device.csv | 29.0 MB | USB connect/disconnect (scenarios 1 and 2) |
| file.csv | 193.1 MB | file copies (to removable media) |
| email.csv | 1,362.1 MB | email volume / size / attachments, external recipients |
| LDAP/*.csv | small | role / department (peer group) |
| answers.tar.bz2 | 1.3 MB | ground truth (insiders.csv + per-scenario event lists) |
| **subtotal without http** | **≈1.65 GB** | under the 2 GB limit |
| http.csv | 14,536.3 MB | web uploads / job-site visits (scenarios 1–2 web signals) |
| r4.2.tar.bz2 (everything) | 4,824.3 MB compressed | alternative single download |

Official source: CMU SEI / KiltHub, "Insider Threat Test Dataset" (r4.2). The HF repo is a mirror of the KiltHub files.
Disk: D: has 270.8 GB free (C: only 12.0 GB, so everything goes on D:).

**Feature mapping, frozen V3 bundle (10 roadmap features → 35 model features)**

The 35 model features are the 10 roadmap features plus, for 7 numeric ones, `_user_z`, `_role_z`, `_user_ratio`
(21 derived), plus 4 hour features (`hour_sin`, `hour_cos`, `hour_dev_from_user`, `hour_dev_from_role`).

| Roadmap feature | From CERT r4.2 (per user-day) | Status |
|---|---|---|
| login_hour | first Logon of the day (logon.csv) | direct |
| is_weekend | date | direct |
| off_hours_flag | same rule as live path (<7, >20, weekend) | direct |
| session_duration_min | Logon→Logoff pairing per PC | direct (derived) |
| distinct_systems_accessed | distinct PCs in logon/device/file | direct |
| unique_ips | CERT has no IPs; distinct PCs is the only proxy | approximation (duplicates the previous one) |
| files_downloaded | file.csv copy events (r4.2 file.csv = copies to removable media) | approximation |
| data_volume_mb | email.csv size + attachments (http has no byte counts) | approximation |
| failed_logins | r4.2 logs only successful Logon/Logoff | cannot — impute (constant) |
| db_queries | no database logs | cannot — impute (as on live Windows hosts) |
| role (peer group) | LDAP Role | direct, but role names differ from the synthetic V3 roles |

Two structural problems for the frozen bundle:
1. Its user and role baselines were fitted on synthetic V3 users. Every CERT user is unseen, so all `_user_z` / `_role_z`
   fall back to global synthetic statistics in synthetic units.
2. The strongest r4.2 signals (USB device use, web uploads, job-site browsing, after-hours activity combined with them)
   have no feature in the 10-feature contract except off_hours_flag.

**Proposal**
- (i) Score CERT user-days with the frozen bundle read-only, as a *transfer* baseline. Expected to be weak; reported
  honestly as such. No writes to ES or to `phase-4/models/`.
- (ii) Because of the mismatch above, a separate research candidate in `phase-4/research/cert_r42_v1/`:
  - Features: the 10-feature contract computed from CERT where possible **plus** CERT-native ones (USB connects, off-hours USB,
    file copies, emails to external domains, email/attachment volume; web features only if http.csv is downloaded).
  - Chronological split by date (no user-day from the future in training); training on normal user-days only.
  - Threshold chosen on validation only; test touched once.
  - Metrics: user-day precision/recall/F1, FPR, AUC; per-insider-scenario detection (insider detected on any malicious
    day, and days-to-detect); per-USER block bootstrap 95% CIs (resample users, not days).
  - Labelled as a research candidate, never replacing the frozen Phase 4 model.

## B) OTRF Security Datasets (real Windows attack-simulation logs)

Source: github.com/OTRF/Security-Datasets, `datasets/atomic/windows/` (155 zips; sizes from the GitHub tree API).
There is **no failed-logon / password-spray (4625) dataset** in that folder, so brute force must come from part C.
Suggested small set (≈4 MB total), host logs only:

| Dataset | Size | Signals |
|---|---|---|
| credential_access/host/empire_mimikatz_logonpasswords.zip | 0.72 MB | LSASS access, 4672, process creation |
| credential_access/host/psh_lsass_memory_dump_comsvcs.zip | 0.02 MB | PowerShell + LSASS dump |
| credential_access/host/cmd_sam_copy_esentutl.zip | 0.04 MB | SAM copy (credential theft by an insider) |
| credential_access/host/rdp_interactive_taskmanager_lsass_dump.zip | 0.40 MB | interactive RDP logon + dump |
| lateral_movement/host/empire_psexec_dcerpc_tcp_svcctl.zip | 0.66 MB | 4624 type 3, service creation |
| lateral_movement/host/covenant_psremoting_command.zip | 0.36 MB | PowerShell remoting |
| lateral_movement/host/schtask_create.zip | 0.13 MB | scheduled task creation |
| defense_evasion/host/empire_wmic_add_user_backdoor.zip | 1.17 MB | new local account (4720) |
| persistence/host/empire_schtasks_creation_standard_user.zip | 0.26 MB | persistence as a standard user |

Plan: a small replay adapter turns each OTRF JSON event into the winlog shape that the Phase 4 live-signal aggregation
reads (4624/4625/4672/4688/4104), runs the engine with **dry-run only** (no ES writes; at most a separate
`sentinel-test-*` index if needed), and records per dataset: user-windows scored, alerts, severity, which signal rules fired.
Note: files containing mimikatz strings may be quarantined by Defender. They would be kept in their own folder. Nothing in
this plan weakens Defender.

## C) Live controlled scenarios on this PC (design only)

A scenario runner script writes the ground truth (`scenario`, `start_utc`, `end_utc`, `expected_signals`) to a JSONL file.
Detection is then read from the normal pipeline and joined on time window plus user.

| # | Scenario | How (benign) | Windows signal | Policy-module rule |
|---|---|---|---|---|
| C1 | Failed-logon burst | 6 wrong passwords for a dedicated local test account via `runas` | 4625 ×6 | account.lockout_threshold (policy 5; host currently 10) |
| C2 | USB insertion | user plugs in their own USB stick | 6416 (needs "Audit PNP Activity") | removable_media.blocked |
| C3 | Off-hours admin activity | elevated command at ~22:00 via a one-off scheduled task | 4672 at off-hours | (UEBA off-hours rule) |
| C4 | Encoded PowerShell | `powershell -EncodedCommand` of `Write-Output sentinel_demo_alert` | 4104 (needs script-block logging) | antivirus / execution policy (manual) |
| C5 | Bulk file copy | copy ~2 GB of dummy files into an audited lab folder | 4663 (needs Object Access auditing + SACL on that folder) | data-handling rule (manual) |

Honest caveats: process-creation auditing (4688) is off on DESKTOP-839O98J, and this host already runs ~3,000 encoded
PowerShell commands every 30 days from dev tooling, so C4 needs the marker string to separate it.

**What the user must do or approve (as administrator):**
1. Create a local test account (e.g. `labtest`) with a throw-away password, and later delete it.
2. Enable the audit policies needed: Logon failures (probably already on), PNP Activity (C2), script-block logging (C4),
   Object Access + a SACL on one lab folder (C5). Each can be reverted afterwards.
3. Plug in their own USB stick at a stated time (C2).
4. Agree a time window for the off-hours run (C3).
5. Approve Winlogbeat shipping the extra channels, if they are not already shipped.

## Effort (estimates)
- A(i) frozen transfer scoring: ~0.5 day after download (parsing 1.6 GB, user-day aggregation, scoring, report).
- A(ii) research candidate with chronological split + bootstrap CIs: ~1–1.5 days (+0.5 day if http.csv is included).
- B OTRF replay (adapter + 9 datasets + report): ~0.5 day.
- C runner + labels + report: ~0.5 day of build + one ~1-hour session with the user present.
