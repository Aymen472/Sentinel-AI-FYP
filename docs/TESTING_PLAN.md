# Sentinel-AI: Testing Plan (Testing and Validation chapters ke liye)

Tareekh: 20 Dec 2026. Testing 4 hisson mein hai:

1. **Automatic tests:** code aur services theek chal rahi hain? (ban chuke hain)
2. **Model evaluation:** AI kitna sahi hai? (ho chuki hai, numbers neeche)
3. **Lab live attack test:** asli laptop se hamla, kya pakda gaya? (21 Dec, 2-3 laptops)
4. **Independent validation:** koi doosra banda khud check kare. (abhi baqi)

Usool: sirf wahi number likhein jo kisi report file mein mojood ho. Jo test fail ho woh bhi likhein.

## 1. Har phase mein kya test karna hai

| Phase | Kya check karna hai | Kaunsa test mojood hai | Kya baqi hai |
|---|---|---|---|
| 1. ELK / SIEM | Containers healthy, Elasticsearch green, Windows logs live, 15 Kibana rules | `verify_all_phases.ps1`; backup aur weekly restore drill | Har rule ka live trigger test. 20 Dec ko 2 band rules theek kiye (section 5) |
| 2. Network AI model | Frozen model badla nahi (SHA-256), accuracy, unseen attacks | `verify_all_phases.ps1`; saved evaluation reports | Lab ka naya traffic |
| 3. Live scoring | Flow se alert tak ka rasta, speed, batch = single score | Verify ke 20 flows; `phase-3\sentinel-ai-inference\tests` (12 tests) | Asli Wi-Fi attack traffic (record kar ke baad mein score hota hai) |
| 4. Insider threat | Ghalat password, PowerShell, recon, admin logon | `phase-4\tests` (25 tests); verify ka dry-run (30 scored, 14 alerts) | Doosre laptop se ghalat password |
| 5. Compliance | 30 controls, evidence file, score | `tests\test_compliance_engine.py`, `tests\test_backup_evidence.py` | Koi doosra banda 5 controls ka evidence khud check kare |
| 6. Dashboard | 9 tabs, live alerts, chatbot, PDF, cases, token ke baghair write band | `tests\` (247 tests), `phase-6\tests` (5 tests); Gemini chat evaluation | 3-5 logon se usability test |
| 7. End-to-end | Sab phases ek saath | `verify_all_phases.ps1` (20 checks) | Final freeze wale din 3 dafa chalana |

## 2. Automatic tests kaise chalayein

Sab phases ka test (2-3 minute):

```powershell
powershell -ExecutionPolicy Bypass -File "D:\Sentinel_AI_Project\verify_all_phases.ps1"
```

Main unit tests (taqreeban 35 second):

```powershell
cd D:\Sentinel_AI_Project\tests; ..\phase-6\.venv-phase6\Scripts\python.exe -m unittest
```

Phase 4 tests (koi bhi `test_*.py` file isi tarah):

```powershell
cd D:\Sentinel_AI_Project; phase-4\.venv-phase4\Scripts\python.exe phase-4\tests\test_live_rules.py
```

Phase 3 batch test (model load hota hai, 1-2 minute):

```powershell
cd D:\Sentinel_AI_Project\phase-3\sentinel-ai-inference; ..\..\phase-2\sentinel-ai-ml\.venv-team\Scripts\python.exe tests\test_batch_scoring.py
```

**20 Dec ka natija:** 289 unit tests, 280 pass, 9 skip (is environment mein kuch optional Python packages nahi), 0 fail.

## 3. Lab live attack test (21 Dec, 2-3 laptops)

Poore commands, ijazat aur cleanup: `docs\LAB_ATTACK_TEST_RUNBOOK.md`. Us mein `lab_20261217` folder ki jagah `lab_20261221` likhein.
Sirf apne laptops, sirf apna private Wi-Fi.

**Test se pehle pass/fail ki shart likh lein** (baad mein na badlein):

| Test | Pass ki shart |
|---|---|
| B: normal browsing, 10 min | False alarm percent record ho (koi pass/fail nahi, sirf asli number) |
| A1: SYN scan, A2: service scan, A3: UDP scan | Attacker IP ke flows par kam az kam 1 alert |
| A4: 10 ghalat passwords | Kibana "Brute-force login attempts" alert 6 minute ke andar (rule har 5 minute chalta hai) |
| A5: halka SYN flood, 60 sec | Attacker IP ke flows par kam az kam 1 alert |

Zaroori baat: A1, A2, A3 aur A5 **live dashboard par nahi aate**. Traffic record hota hai aur test ke baad score hota hai.
Thesis mein isay "offline scoring of live-captured traffic" likhein, "real-time detection" nahi.

Har attack ke liye ye likhein:

| Attack | Start UTC | End UTC | Attacker flows | Alert wale flows | Recall % | Pakda? | Pehla alert (sec) |
|---|---|---|---|---|---|---|---|
| B | | | | | (FPR) | - | - |
| A1 | | | | | | | |
| A2 | | | | | | | |
| A3 | | | | | | | |
| A4 | | | (4625 events) | | - | | |
| A5 | | | | | | | |

FPR = normal flows par ghalat alerts / kul normal flows. Recall = pakde gaye attack flows / kul attack flows.
Screenshots: Kibana alert, dashboard Phase 4 tab, attacker ka terminal.

## 4. Independent validation (abhi baqi)

Ab tak zyada tar tests team ne khud likhe aur khud chalaye. Is liye ye 4 cheezein kisi aur se karwayein:

1. **Dobara chalana:** aik member jis ne code nahi likha, verify khud chalaye aur natija sign kare.
2. **Blind attack:** attacker 3 attacks chune aur order aur time **chupa kar** likhe. Dashboard wala banda likhe ke kya aur kab dekha. Phir dono lists milayein.
3. **Naye chatbot sawal:** koi bahar ka banda 20 sawal likhe. Sahi jawab pehle Kibana se nikal lein, phir chatbot se milayein.
4. **Usability:** 3-5 log ye 4 kaam karein: sab se naya High alert dhoondna, us ki wajah batana, PDF report banana, compliance ka aik gap batana. Time aur kamyabi likhein.

## 5. 20 Dec ko mile masle (test se pehle dekhne hain)

| Masla | Asar |
|---|---|
| Kibana ke 2 rules ("New service installed", "Audit policy changed") ki andruni API key invalid hai | **20 Dec ko theek ho gaya:** nayi key bani, ab 15/15 rules chal rahe hain. 14 din ke purane logs par dono apne events dhoond lete hain (8 service install, 1 audit policy change). Kharabi ke dauran 19 Dec ka aik event (7045) chhoot gaya tha |
| Chatbot ne "24 ghante mein kitne high/critical alerts" ka jawab 6 diya | **20 Dec ko theek ho gaya:** ab Elasticsearch se ginta hai aur live aur test alag batata hai. AI ke baghair wala (local) jawab abhi bhi sirf insider alerts batata hai |
| `verify_all_phases.ps1` aik dafa fail hua (12:31 UTC, Phase 3 replay), phir 12:34 UTC par dobara chalaya to 0 FAIL | Pehli dafa ki wajah record nahi hui, PC par us waqt aur kaam bhi chal raha tha. Script ab error likhti hai. Verify ke waqt baqi bhari kaam band rakhein |
| 324 cases mein se 323 open | Dekhe gaye 100 naye cases sab test replay ke hain. Asli case in mein chup sakta hai |

## 6. Thesis ke liye numbers

### Testing chapter (system sahi chalta hai?)

| Number | Ab ki value | File |
|---|---|---|
| Phase 7 checks | 21 PASS, 2 WARN, 0 FAIL (2026-12-26) | `phase-7\reports\phase7_e2e_evaluation.json` |
| Unit tests | 289 total: 280 pass, 9 skip, 0 fail | section 2 ke commands |
| Replay flows | 10/10 benign, 10/10 attack, 20/20 Elasticsearch mein | Phase 7 report |
| Live alert dashboard tak | median 113 ms, p95 163 ms, n=10 | `phase-7\reports\sse_latency_20261213T145654Z.json` |
| Speed (API, 1 client) | 1.5 se 12.5 flows/sec | `phase-7\reports\throughput_20261219T*.json` |
| Restore drill | `restore_drill.json` se final din ki value | `phase-5\docs\evidence\restore_drill.json` |

### Validation chapter (AI kitna sahi hai?)

| Number | Value | Sath mein ye zaroor likhein |
|---|---|---|
| Phase 2 v4, dev split | accuracy 99.26%, FPR 4.40% | Aik hi dataset ka hissa |
| Purane Phase 2 models (v4 nahi), unseen Friday | recall 0% (Random Forest) / 2.14% (XGBoost) | Asli kamzori |
| Alag development model (v4 nahi), CICDDoS2019 Portmap | recall 0.0113% | Asli kamzori |
| v4, Friday pcap (Java exporter) | FPR 31.7%; adapter ke sath 21.8% | Wohi capture, alag exporter |
| v11j (23 December se live alerts ka faisla), Mon-Thu model | FPR 4.90% held-out Monday par, 0.435% Friday par; DDoS 89.90%, unseen Botnet 0/736 | Friday se exporter ka farq bhi dekha gaya tha, is liye 4.90% zyada munsif number hai |
| Phase 4, SPEDIA 2025 | F1 0.7606, FPR 2.92%, AUC 0.9206 | Per-user CI 0.541 se 0.913, sirf 11 users |
| Phase 4, V3 | F1 0.9242, AUC 0.9981 | Synthetic data |
| Phase 4, live rules v2 | false alerts 83/163 se 1/148 user-hours | Sirf aik PC ka data |
| CERT r4.2 v4 (research) | AUC 0.994 | Unseen scenario 2: 0/10. Deployed nahi |
| Gemini chatbot, 46 sawal | Strict hand review: run 1 43/46, run 2 45/46 | Run 2 fixes ke baad hai, blind nahi |
| Compliance | 89.5%, evidence coverage 100% | Apna assessment, official certification nahi |
| **Lab attack test** | 21 Dec ko bharein | Kam devices, aik hi Wi-Fi |
| **Independent validation** | baqi | Kis ne kiya aur kab |

Compliance aur posture score roz badal sakte hain. Final freeze wale din aik hi run ke numbers likhein, alag dinon ke mix na karein.

---

## One-page checklist

**Test se pehle**
- [ ] `verify_all_phases.ps1`: FAIL=0
- [x] Section 5 ke 2 Kibana rules theek ho gaye (20 Dec)
- [ ] Dono device owners ki likhit ijazat
- [ ] Sab laptops aik hi private Wi-Fi par, clock sync (`w32tm /resync`)
- [ ] Pass/fail ki shartein likh li (section 3)

**Lab test (21 Dec)**
- [ ] Capture chalu, 10 min normal browsing
- [ ] A1, A2, A3, A4, A5: har aik ka UTC start aur end
- [ ] Kibana aur dashboard ke screenshots
- [ ] Capture band, firewall rules wapas hataye
- [ ] Traffic score kiya, section 3 ka table bhara

**Independent validation**
- [ ] Doosre member ne verify khud chalaya
- [ ] Blind attack test aur dono lists ka muqabla
- [ ] 20 naye chatbot sawal
- [ ] 3-5 users ka usability test

**Thesis**
- [ ] Final freeze: verify 3 dafa, JSON files save
- [ ] Section 6 ke numbers aik hi din ke
- [ ] Fail hone wale tests aur limitations bhi likhein
