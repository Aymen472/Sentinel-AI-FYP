# Sentinel-AI Real-Time Alerting: Setup Guide (Email + Heartbeat)

Ye guide beginner ke liye hai: step by step, Roman Urdu mein. Is ke baad High/Critical alerts aap ki email par aayenge, roz subah 08:00 baje (Pakistan time) digest aayega, aur agar PC/dashboard band ho jaye to healthchecks.io aap ko email karega.

> Abhi kya chal raha hai (bina kisi setting ke):
> - Dashboard par **live alert stream** (har nayi High/Critical alert 2-3 second mein, toast + beep + desktop pop-up).
> - Dashboard data har **15 second** baad khud refresh hota hai.
> - Email notifier **DRY-RUN** mode mein hai: email bhejne ki bajaye `.eml` file `phase-6\reports\outbox\` mein likhta hai. Har notification ka record `phase-6\reports\notifications_audit.jsonl` mein hai (password kabhi nahi likha jata).
>
> Neeche wali settings dalne ke baad notifier khud **SMTP mode** mein chala jayega.

---

## Part 1: Gmail App Password banana (5 minute)

Gmail aam password se SMTP login nahi karne deta. Is ke liye ek alag "App Password" banta hai (16 letters). Ye sirf is kaam ke liye hota hai aur kabhi bhi delete kiya ja sakta hai.

1. Browser mein apne Gmail account mein login karein.
2. Kholein: **https://myaccount.google.com/security**
3. **"2-Step Verification"** ON honi chahiye. Agar OFF hai to us par click karein aur phone se ON kar lein (App Password iske baghair nahi banta).
4. Ab kholein: **https://myaccount.google.com/apppasswords**
   (Agar page na khule to Security page ke upar search box mein "App passwords" likhein.)
5. "App name" mein likhein: `Sentinel-AI` aur **Create** dabayein.
6. Ek 16-letter password dikhega (jaise `abcd efgh ijkl mnop`). Isay **copy** kar lein. Ye dobara nahi dikhega.
   - Isay chat, screenshot ya GitHub par kabhi share na karein.
   - KeePassXC mein "Sentinel Gmail App Password" naam se save kar lein.

## Part 2: healthchecks.io free check banana (5 minute)

Ye "dead-man's switch" hai: dashboard har 5 minute baad healthchecks.io ko "main zinda hoon" ping karta hai. Agar 15 minute tak ping na aaye (PC so gaya, band ho gaya, Docker ruk gaya) to healthchecks.io aap ko email karta hai.

1. Kholein **https://healthchecks.io** aur **Sign Up** karein (free plan kaafi hai). Email verify kar lein.
2. Dashboard mein **"Add Check"** dabayein.
3. Settings:
   - **Name:** `Sentinel-AI SOC`
   - **Schedule:** "Simple"
     - **Period:** `5 minutes`
     - **Grace Time:** `10 minutes`
   - **Save** karein.
4. Check ke page par **"Integrations"** mein **Email** ON ho (sign-up wali email by default hoti hai).
5. Check ke page par **Ping URL** dikhega, jaise:
   `https://hc-ping.com/1234abcd-....`
   Isay copy kar lein. (Ye bhi secret jaisa hai; public na karein.)

> Note: jab ES ya Phase 3 (ports 8000/8001) band ho to dashboard `/fail` ping bhejta hai, us se bhi aap ko email aayega. Agar Phase 3 aap jaan boojh kar band rakhte hain aur ye email nahi chahiye, to neeche `HEARTBEAT_REQUIRE_PHASE3=0` likh dein.

## Part 3: Values ko Phase 6 env file mein dalna

Settings **sirf** is file mein jati hain: `D:\Sentinel_AI_Project\phase-6\.env.dashboard`
(Ye file `.gitignore` mein hai, GitHub par nahi jati.)

1. Notepad kholein: Start menu, "Notepad" likhein, Enter.
2. **File, Open**, aur ye path paste karein: `D:\Sentinel_AI_Project\phase-6\.env.dashboard`
   (Neeche "Text Documents" ko **"All Files"** kar dein, warna file nazar nahi aayegi.)
3. File mein pehle se 2 lines hain (dashboard ka ES account). **Unhein mat chhedein.**
4. File ke **aakhir** mein ye lines add karein (apni values ke saath):

```
SMTP_HOST=smtp.gmail.com
SMTP_PORT=587
SMTP_USER=aap_ki_gmail@gmail.com
SMTP_APP_PASSWORD=abcdefghijklmnop
ALERT_EMAIL_TO=aap_ki_gmail@gmail.com
HEALTHCHECKS_PING_URL=https://hc-ping.com/aap-ka-uuid
```

   - `SMTP_APP_PASSWORD`: Part 1 wala 16-letter password, **spaces hata kar**.
   - `ALERT_EMAIL_TO`: jahan alerts chahiye. Do log hon to comma lagayein: `a@gmail.com,b@gmail.com`
   - Quotes (`"`) na lagayein.
5. **Ctrl+S** se save karein aur Notepad band kar dein.

Optional settings (zaroorat ho to hi):

| Setting | Default | Matlab |
|---|---|---|
| `NOTIFY_ENABLED` | `1` | `0` likhne se email/digest/heartbeat band |
| `NOTIFY_WINDOW_SECONDS` | `300` | alerts ko kitne second ke group mein jor kar 1 email bheje |
| `NOTIFY_DIGEST_HOUR` | `8` | daily digest ka waqt (Pakistan time, 0-23) |
| `NOTIFY_SEVERITIES` | `high,critical` | kin severities par email aaye |
| `HEARTBEAT_REQUIRE_PHASE3` | `1` | `0` = Phase 3 band ho to bhi heartbeat "ok" |
| `DOWNTIME_ALERT_SECONDS` | `600` | itne second se zyada band rehne par "back online" email |
| `SOC_DASHBOARD_URL` | `https://soc.sentinel.lab` | email mein dashboard ka link |

## Part 4: Dashboard restart karna (settings load karne ke liye)

PowerShell kholein (Start, "PowerShell") aur ye 2 commands ek ek kar ke chalayein:

```powershell
cd D:\Sentinel_AI_Project\phase-6
```

```powershell
docker compose up -d sentinel-dashboard
```

(`--build` ki zaroorat nahi; sirf env file badli hai. Container dobara ban kar nayi settings parh lega. Data delete nahi hota.)

1-2 minute baad check karein:

```powershell
(Invoke-RestMethod http://127.0.0.1:8080/health).realtime.notifier | Format-List
```

Ye dikhna chahiye:
- `mode : smtp` (agar `dry-run` hai to `missing_settings` mein dekhein kaun si line reh gayi)
- `healthchecks_configured : True`

## Part 5: Test karna

1. **Live stream:** browser mein https://soc.sentinel.lab kholein (login + TOTP). Upar **"● LIVE"** green hona chahiye. **"🔔 Enable alerts"** dabayein aur browser ka "Allow notifications" OK karein (ek chhoti beep aayegi).
2. **Test alert:** PowerShell mein Phase 3 replay chalayein (sirf test data, `test_run=true`):

```powershell
D:\Sentinel_AI_Project\phase-2\sentinel-ai-ml\.venv-team\Scripts\python.exe D:\Sentinel_AI_Project\phase-3\sentinel-ai-inference\replay_e2e_test.py
```

   - 2-3 second mein dashboard par laal toast + beep + desktop pop-up.
   - Network alerts mein "Why (SHAP)" pehle "computing…" dikhata hai, phir khud bhar jata hai.
3. **Email:** 5 minute ke andar ek grouped email aayegi, jaise
   `[Sentinel-AI] HIGH: 10 alerts in 10 groups (08:05-08:10 PKT) [TEST DATA]`.
   Na aaye to Spam folder dekhein, aur `phase-6\reports\notifications_audit.jsonl` ki aakhri line mein `result` aur `error` dekhein.
4. **Heartbeat:** healthchecks.io par check ka status 5 minute mein **"Up"** (green) ho jana chahiye.

## Masle aur hal

| Masla | Hal |
|---|---|
| `mode: dry-run` hi reh gaya | `.env.dashboard` mein koi line missing/ghalat hai; `missing_settings` dekhein; Part 4 dobara |
| Audit mein `SMTPAuthenticationError` | App Password ghalat ya spaces ke saath hai; naya App Password bana kar dalein |
| "● reconnecting…" laal | dashboard restart ho raha hai ya PC soya tha; page khud reconnect karta hai |
| Desktop pop-up nahi aata | "Enable alerts" dabayein; browser site settings mein Notifications = Allow |
| healthchecks.io "Down" email | PC so gaya / Docker band / ES ya Phase 3 band. PC jagayein; `docker ps` dekhein; Phase 3: `phase-3\sentinel-ai-inference\start_phase3.ps1` |
| Bahut zyada emails | `NOTIFY_WINDOW_SECONDS=900` (15 min) ya `NOTIFY_SEVERITIES=critical` |

## Security notes

- Passwords **sirf** `.env.dashboard` mein. Chat, screenshots, README, GitHub mein kabhi nahi.
- Email STARTTLS ke saath certificate verify kar ke bhejte hain (koi `verify=False` nahi).
- Audit log mein recipients masked hain (`a***@gmail.com`), password kabhi nahi.
- App Password band karna ho to https://myaccount.google.com/apppasswords par delete kar dein.
