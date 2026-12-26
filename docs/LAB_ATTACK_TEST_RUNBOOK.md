# Sentinel-AI: Lab Attack Test Runbook (17 Dec 2026)

Ye test ~1.5-2 ghante ka hai. Is mein aap ka PC (**victim**) aur group member ka laptop (**attacker**) ek hi Wi-Fi par honge.
Attacker se halke, controlled attacks chalenge, aur hum dekhenge ke Sentinel-AI unhein pakadta hai ya nahi.

> **Imandari wali baat (pehle se samajh lein):**
> - **Windows attacks (ghalat password / 4625)** live pakde jate hain: Winlogbeat → Elasticsearch → Kibana rules + Phase 4 UEBA.
> - **Network attacks (scan, flood)** ke liye is PC par koi live flow exporter nahi chal raha. Is liye network traffic
>   **record** hoga (pktmon), aur test ke baad official Java CICFlowMeter + frozen v4 model se score hoga (~15-20 min).
>   Ye wahi feature extractor hai jis par model train hua, is liye ye zyada sahi natija deta hai.
> - Model ki **false alarms** zyada hain (Friday par benign FPR ~21-30%; 16 Dec ke 1-min ghar ke Wi-Fi test mein 457 mein se 216 flows par alert).
>   Is liye baseline (normal browsing) ka FPR alag se naapa jayega, aur attacks ko attacker IP ke flows se parkha jayega. Ye asli natija hai, report mein jayega.

---

## 1. Scope aur safety (sab se pehle)
- Sirf **team ke apne devices**, sirf **ghar/lab ka private Wi-Fi**. Koi bahar ka IP, website ya doosre ka device target nahi hoga.
- Dono device owners ki **likhit ijazat** (WhatsApp message bhi kaafi hai): "Main apne device par 17 Dec ke lab test ki ijazat deta/deti hoon."
- Sirf **halki speed** wale commands jo neeche diye hain. Koi aur tool/command nahi.
- Har attack ka **stop**: attacker ke terminal mein `Ctrl + C`. Agar PC hang ho, sab attacks foran band.
- Test ke baad **cleanup** (Section 7) zaroor karein.

## 2. Roles
| Role | Kaun | Kaam |
|---|---|---|
| Victim | Aap ka PC `DESKTOP-839O98J` | Capture chalana, dashboard dekhna |
| Attacker | Group member ka laptop (Kali Linux behtar, ya Windows + Nmap) | Commands chalana |
| Time-keeper | Teesra member (ya attacker khud) | Har attack ka **UTC** start/end time likhna |

## 3. Victim (aap ka PC) ki tayyari, ~20 min
Sab commands **PowerShell (Run as administrator)** mein.

1. **Docker/SIEM check:** Docker Desktop khula ho. Phir:
   ```powershell
   powershell -ExecutionPolicy Bypass -File "D:\Sentinel_AI_Project\verify_all_phases.ps1"
   ```
   Aakhir mein `FAIL=0` aana chahiye. (Agar Docker "Reset to factory defaults" dikhaye to **kabhi click na karein**; `scripts\fix_docker_stale_socket.ps1` chalayein.)
2. **Apna Wi-Fi IP:**
   ```powershell
   ipconfig
   ```
   "Wireless LAN adapter Wi-Fi" ke neeche `IPv4 Address` (aaj tha `192.168.1.4`). Isay **VICTIM_IP** likh lein.
3. **Clock sync** (dono devices par time sahi ho):
   ```powershell
   w32tm /resync
   ```
4. **Firewall (temporary, sirf attacker ke IP ke liye).** Aap ka Wi-Fi "Public" profile par hai, jo bahar se aane wale connections block karta hai.
   Attacker ka IP (Section 4) mil jaye to (`ATTACKER_IP` ki jagah asli IP):
   ```powershell
   New-NetFirewallRule -DisplayName "Sentinel-Lab-Temp-SMB" -Direction Inbound -RemoteAddress ATTACKER_IP -Protocol TCP -LocalPort 445 -Action Allow
   New-NetFirewallRule -DisplayName "Sentinel-Lab-Temp-ICMP" -Direction Inbound -RemoteAddress ATTACKER_IP -Protocol ICMPv4 -IcmpType 8 -Action Allow
   ```
   Wapas band karna Section 7 mein hai. (Scans in rules ke baghair bhi capture mein dikhte hain; SMB rule A4 ke liye zaroori hai.)
5. **Network capture shuru (pktmon, Windows mein built-in):**
   ```powershell
   New-Item -ItemType Directory -Force D:\lab_20261217
   pktmon filter remove
   pktmon start --capture --comp nics --pkt-size 0 -s 4096 -f D:\lab_20261217\lab.etl
   ```
   **Test ho chuka hai (16 Dec):** pktmon ka Wi-Fi capture raw 802.11 frames likhta hai, is liye scoring se pehle
   `pcap_wifi_to_eth.py` usay Ethernet mein badalta hai (Section 6). Test: 41,431 packets → 457 sahi flows (IP, port, dono directions).
   *Backup raasta:* Wireshark install karein (Npcap ke saath) aur `"C:\Program Files\Wireshark\dumpcap.exe" -i Wi-Fi -w D:\lab_20261217\lab.pcapng` use karein (is mein conversion ki zaroorat nahi).
6. **Dashboards kholein:** browser mein `https://soc.sentinel.lab` (login `aymen` + KeePassXC ka TOTP) aur
   Kibana `https://localhost:5601` → Security → Alerts.

## 4. Attacker ki tayyari, ~10 min
- **Kali:** `sudo apt install -y nmap hping3` (aksar pehle se hote hain).
- **Windows:** https://nmap.org/download se Nmap install (Npcap ke saath).
- Apna IP: Kali `ip a` / Windows `ipconfig` → **ATTACKER_IP** victim ko batayein (firewall step 3.4 ke liye).
- Connectivity: `ping VICTIM_IP` (4 replies; firewall step ke baad).

## 5. Timeline (har step ka UTC time likhein)
UTC time dekhne ke liye (victim PC par):
```powershell
(Get-Date).ToUniversalTime().ToString('s')
```
Har attack ke beech **2-3 minute ka gap**.

| # | Step | Kahan | Command | Kitni der | Start UTC | End UTC |
|---|---|---|---|---|---|---|
| B | Benign baseline | Victim | Normal browsing (YouTube, Google, news). Attacker kuch nahi karta. | 10 min | | |
| A1 | Nmap SYN scan | Attacker | `sudo nmap -sS -T3 VICTIM_IP` | ~2-5 min | | |
| A2 | TCP connect + service scan | Attacker | `nmap -sT -sV --top-ports 1000 VICTIM_IP` | ~5 min | | |
| A3 | UDP scan (top 100) | Attacker | `sudo nmap -sU --top-ports 100 VICTIM_IP` | ~5-10 min | | |
| A4 | Ghalat password (SMB), 10 dafa | Attacker (Windows) | `net use \\VICTIM_IP\IPC$ /user:sentinel_test wrongpass` (10 baar; har baar error aana theek hai), phir `net use * /delete /y` | ~3 min | | |
| A4 (Kali) | Wahi, Kali se | Attacker (Kali) | `for i in $(seq 1 10); do smbclient -L //VICTIM_IP -U sentinel_test%wrongpass; done` | ~3 min | | |
| A5 | Halka SYN flood, 60 sec | Attacker (Kali) | `sudo timeout 60 hping3 -S -p 445 -i u10000 VICTIM_IP` (~100 packets/sec) | 1 min | | |
| A5 (Windows) | Ping flood ka halka version | Attacker (Windows) | `ping -n 60 -l 1000 VICTIM_IP` | 1 min | | |

Stop: har command `Ctrl + C` se ruk jati hai. `timeout 60` wala khud ruk jata hai.

## 6. Test ke dauran kya dekhna hai
- **A4 (ghalat password):** 1-2 min mein Kibana → Security → Alerts mein **"Sentinel-AI - Brute-force login attempts"** aana chahiye.
  Phase 4 UEBA ke liye victim par:
  ```powershell
  D:\Sentinel_AI_Project\phase-4\.venv-phase4\Scripts\python.exe D:\Sentinel_AI_Project\phase-4\src\run_elk_pipeline.py --mode live-windows --hours 1
  ```
  Dashboard ke **INSIDER UEBA** hisse mein `sentinel_test` ka alert (risk score) dikhega.
- **A1-A3, A5 (network):** live dashboard par nahi aayenge (upar wali imandari wali baat). Ye test ke baad score honge.

### Test ke baad scoring (~20 min, main karunga)
1. Capture band:
   ```powershell
   pktmon stop
   pktmon etl2pcap D:\lab_20261217\lab.etl -o D:\lab_20261217\lab.pcapng
   ```
2. Timeline table mujhe bhej dein (attacker IP, victim IP, har step ka UTC start/end).
3. Main ye chalaunga (official Java CICFlowMeter → adapter → frozen v4, model read-only):
   ```powershell
   cd D:\Sentinel_AI_Project\phase-3\sentinel-ai-inference
   ..\..\phase-2\sentinel-ai-ml\.venv-team\Scripts\python.exe pcap_wifi_to_eth.py D:\lab_20261217\lab.pcapng D:\lab_20261217\lab_eth.pcapng
   ..\..\phase-2\sentinel-ai-ml\.venv-team\Scripts\python.exe score_pcap_java.py D:\lab_20261217\lab_eth.pcapng D:\lab_20261217\scored
   ..\..\phase-2\sentinel-ai-ml\.venv-team\Scripts\python.exe lab_results.py D:\lab_20261217\scored\lab_eth_scored.csv D:\lab_20261217\timeline.json D:\lab_20261217\lab_results.json
   ```
4. Natija: har attack **pakda gaya ya nahi**, **pehla alert kitne second mein**, aur baseline mein **false alarms**. Report mein bilkul asli numbers.

## 7. Troubleshooting aur cleanup
- `ping` reply na aaye: firewall step 3.4 dobara check karein; dono ek hi Wi-Fi par hon (guest Wi-Fi par devices ek doosre ko nahi dekh sakte).
- Docker/dashboard band ho jaye: Docker Desktop restart; phir verify. (Factory reset kabhi nahi.)
- PC slow ho: Ollama/chatbot band rakhein; scans `-T3` hi rakhein.
- **Cleanup (zaroori):**
  ```powershell
  pktmon stop
  Remove-NetFirewallRule -DisplayName "Sentinel-Lab-Temp-SMB"
  Remove-NetFirewallRule -DisplayName "Sentinel-Lab-Temp-ICMP"
  ```
  Attacker laptop par: `net use * /delete /y` (Windows).

## 8. Ports 9200 aur 8002 jaan boojh kar kholna (sirf agar test ko chahiye)
Elasticsearch (9200) aur compliance API (8002) ab sirf isi PC se khulte hain (`127.0.0.1`). **Upar wale test A1 se A5 ko in ki zaroorat nahi.**
Sirf tab kholein jab kisi test mein attacker laptop se inhi ports tak pohanchna ho. 8002 par login nahi hota, is liye test ke foran baad band karein.

Kholna (ek hi PowerShell window mein, project folder se):
```powershell
$env:SENTINEL_BIND_ADDR = "0.0.0.0"
docker compose --project-directory "phase-1\Sentinel AI" up -d elasticsearch
docker compose --project-directory phase-5 up -d
```
Band karna:
```powershell
Remove-Item Env:SENTINEL_BIND_ADDR
docker compose --project-directory "phase-1\Sentinel AI" up -d elasticsearch
docker compose --project-directory phase-5 up -d
```
Jab tak ports khule hain, `verify_all_phases.ps1` ka port check FAIL dega. Ye jaan boojh kar hai.

Elasticsearch dobara shuru hone ke baad apne shards load karne mein 10 se 15 minute le sakta hai. Is dauran cluster `red` rehta hai aur verify `NOT_READY` likh sakta hai. Data theek hota hai, bas intezar karein.
