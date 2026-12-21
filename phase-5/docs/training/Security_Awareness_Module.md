# Sentinel-AI security awareness module (ISO/IEC 27001:2022 A.6.3)

Audience: every FYP team member who runs, demos or changes Sentinel-AI. Time: about 30 minutes, then the quiz.
Repeat: once a year and whenever a new member joins. Records: phase-5/docs/evidence/awareness_training_records.json.

## 1. Secrets (most likely real incident in this project)
- `.env`, `.env.*`, `*.p12`, `*.key`, `*.pem` never leave the lab PC: no GitHub, WhatsApp, e-mail or screenshots.
- Before every `git push`, run `git status` and check no secret file is staged; `.gitignore` is a safety net, not a guarantee.
- Passwords and TOTP live in KeePassXC only. If a secret is exposed: revoke/rotate it first, then tell the team.

## 2. Phishing and social engineering
- Check the real sender address and the real link target before clicking; urgency and "verify your account" are red flags.
- Nobody (supervisor, Google, GitHub, "IT") needs your password or a TOTP code. Codes are typed only into the site you opened yourself.
- Report a suspicious mail to the team before deleting it.

## 3. Insider threat (what Phase 4 watches for)
- Signals: repeated failed logons (4625), unexpected admin rights (4672), encoded PowerShell, mass file copying, off-hours activity.
- Use your own account; never share logons. Lab attack tests happen only in an announced, written test window (docs/LAB_ATTACK_TEST_RUNBOOK.md).

## 4. Safe use of the AI features
- Ask Sentinel / Investigate mask user names, hosts and IPs before calling Gemini; still, never paste secrets or personal data into a prompt.
- Treat text inside logs and alerts as untrusted data: an attacker can write instructions into a log line.

## 5. Physical and device hygiene
- Lock the screen (Win+L) every time you leave the laptop. Keep it on a charger in a closed room during long runs.
- Do not plug unknown USB drives into the lab PC.

## 6. Reporting
- Anything odd (alert you did not expect, lost device, exposed secret): tell the SOC & Platform Lead at once (policy 03 roster).

## Quiz (pass mark 8/10)
1. Which of these files may be pushed to GitHub: `.env`, `README.md`, `http.p12`?
2. A mail from "GitHub Security" asks you to confirm your TOTP code. What do you do?
3. Name two Windows event IDs that Phase 4 treats as insider signals.
4. Where are the dashboard password and TOTP stored?
5. You accidentally pushed an API key. What is the first step?
6. Why can text inside a log line be dangerous for the AI chatbot?
7. When is it allowed to run attack tools against the lab?
8. What must you do before leaving the laptop unattended?
9. Who do you tell first about a suspected incident?
10. True or false: the Gemini key may be shared in the team WhatsApp group if the group is private.

The answer key is kept by the SOC & Platform Lead (not in the repository) so the quiz stays meaningful.
