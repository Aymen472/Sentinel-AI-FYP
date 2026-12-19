---
title: "Sentinel-AI — Agentic AI / LLM Demo Script (Supervisor, 17 Dec 2026)"
---

# Sentinel-AI — AI / LLM wala hissa supervisor ko kaise dikhana hai

*Live check: 16 Dec 2026, ~21:35 PKT, dashboard `http://127.0.0.1:8080` par. Neeche diye sab sawal aur buttons aaj live chala kar dekhe gaye.*

> **Update 19 Dec 2026:**
> - **Ask Sentinel ke do raaste hain.** Google Gemini ki key (free tier) lagi ho to Gemini khud read-only tools chunta hai (`gemini_chat.py`; Claude bhi optional hai). Key ya internet na ho to local router (`chat_router.py`) sawal ko misaal wale sawalon se mila kar sahi data chunta hai. Panel mein likha aata hai ke kaunsa chal raha hai. Gemini wala raasta 19 Dec 2026 ko asli key ke saath 12 sawalon aur Investigate par chala kar dekha gaya; yeh chhota check hai, accuracy score nahi. Us waqt gemini-3.8-flash bohat slow tha, is liye jawab gemini-3.5-flash-lite ne diye.
> - **Naya button "Investigate"** har alert par: logons, IP, host, related alerts aur cases check karta hai. Planner Gemini hai, rule-based backup (`alert_investigator.py`).
> - **Data kahan jaata hai:** Explain, PDF report aur local router mein sab kuch laptop par rehta hai. Gemini wale raaste mein sawal aur lookup results Google ko jaate hain, account, host aur IP ke naam chhupa kar. Free tier par Google yeh data apne products behtar karne ke liye use kar sakta hai. Naam chhupana exposure kam karta hai, anonymity ki guarantee nahi.

## 1. Kaunsa AI feature kahan hai (dashboard + code)

| Feature | Dashboard par kahan | API endpoint | Code file (phase-6/src) |
|---|---|---|---|
| Local LLM connection (Ollama) | (background) | Ollama `http://127.0.0.1:11434` | `llm_ollama.py` |
| **Alert Explainer** | Live Unified Alerts Stream → har alert card par **🤖 Explain** button | `GET /api/alerts/explain?id=<alert_id>` | `alert_explainer.py` |
| **AI Security Chatbot** | Neeche right corner **💬 Ask Sentinel** (panel mein **AI** checkbox) | `POST /api/chat` | `chatbot.py` |
| **Compliance RAG** (NIST CSF 2.0 + Phase 5) | Isi chatbot mein, jab sawal mein control ID ya policy/why/kyun ho | `POST /api/chat` (intent `compliance_knowledge`) | `compliance_rag.py` |
| **Investigation Agent (agentic)** | PDF report → **Section 5 "AI-Powered Threat Investigation"** → "Investigation by AI agent" row | `/api/report/generate` (top bar **⬇ Download Report**) | `investigation_agent.py` + `ai_investigation.py` |
| **PDF Assessment Report** (11 sections) | Top bar: **🕒 Report range** + **AI** checkbox + **⬇ Download Report** | `/api/report/generate` | `assessment_pdf.py`, `assessment_data.py` |
| **Evaluation** (50 alerts) | — (report file) | — | `evaluate_ai.py` → `phase-6/reports/ai_evaluation.md` |

Model setup script: `scripts/setup_ollama.ps1` (Ollama + model `D:\ollama\models` par).

## 2. Demo order (click-by-click, ~12-15 min)

**Step 0 — Intro (30 sec):** "Hamara AI layer do hisson mein hai: ML models detect karte hain (Phase 2/3/4, frozen), aur local LLM sirf **explain** karta hai. LLM kabhi severity, compliance status ya score change nahi karta."

**Step 1 — Chatbot (facts mode, fast).** 💬 Ask Sentinel kholo. Pehle **AI checkbox OFF** karke 2 sawal poochho (jawab <1 sec, seedha Elasticsearch se):

1. `How many failed logins in the last 24 hours?` → Event 4625 count + brute-force check (aaj: 12 failures, sentinel_test 10).
2. `pichle 24 ghante mein kya hua?` → Roman Urdu bhi samajhta hai (summary intent).

Phir **AI checkbox ON** karke:

3. `What is our security posture score?` → score, grade aur risk level (live snapshot se, din ke saath badalta hai).
4. `Any insider threat alerts in the last 7 days?`
5. `How many network attacks in the last 7 days?` → dikhana ke ye khud bata deta hai "Replay/test traffic (CICIDS2017), not real attacks" — honesty built-in.

6. `Kal raat kis ne login kiya?` aur `Did IT STOCK do anything unusual in the last 7 days?` → waqt aur naam khud samajhta hai. Agar us waqt PC band tha to jawab yehi batata hai, "koi login nahi" nahi kehta.

Kehna (key ke baghair): "Sawal ko misaal wale sawalon se milaya jata hai, phir ek fixed read-only query chalti hai. Ginti wala jawab code likhta hai, Roman Urdu ya English mein, kyun ke 19 Dec ke live test mein chhote local model ne ghalat jumle likhe (maslan 'log clear hua', jab ke ginti 0 thi). Local LLM sirf compliance ke text sawalon par likhta hai, source ke saath." Key ke saath: "Gemini khud chunta hai ke kaunse read-only tools chalane hain."

**Step 2 — Compliance RAG.** Isi chatbot mein:

7. `What does NIST CSF 2.0 DE.CM-01 require?` → official NIST CSWP 29 text se jawab + [S1] [S2] sources with BM25 score aur file name.
8. `Why is PR.AA-03 only partially compliant?` → Phase 5 audit result + evidence (Authelia MFA sirf web par; ES 9200, Windows logon, 8002 covered nahi).

Kehna: "Retrieval BM25 hai — deterministic, har hit ka score aur file dikhta hai, isliye examiner verify kar sakta hai."

**Step 3 — Alert Explainer.** Live Unified Alerts Stream mein **INSIDER UEBA DESKTOP-839O98J\\sentinel_test** wala alert dhoondo (ye 16 Dec ke live insider test se hai, real, test data nahi) → **🤖 Explain**. Explanation, Impact, Fix aata hai; facts (MITRE T1110/T1078, next steps) code se aate hain. Phir ek **NETWORK AI ... REPLAY_TEST** alert par Explain → upar laal **⚠ Test data** line dikhao (ye code lagata hai, model nahi).
Doosri dafa wahi alert explain karo → instant (cache).

**Step 4 — Agentic investigation + PDF report.** Top bar: Report range **Last 24 hours**, **AI ✔**, **⬇ Download Report**. ~3 min lagte hain (CPU) — is dauran slides/code dikha do. PDF mein:

- **Section 5 "AI-Powered Threat Investigation"**: har incident ke liye rule-based correlation → "AI-generated explanation" → "Possible attack scenario" → **"Investigation by AI agent"** (steps: `user_ueba_history`, `logon_history`, `privilege_changes`, `host_activity` ...).
- Section 7 compliance gaps, Section 11 appendix "F. AI / LLM model information".
Backup: aaj ka bana hua report `phase-6/reports/assessments/SAI-AR-20261216-122232-24H-FF8E70.pdf` pehle se khol ke rakho.

**Step 5 — Code + eval (2 min).** VS Code mein `investigation_agent.py` ka top docstring (safety rules) aur `phase-6/reports/ai_evaluation.md` dikhao.

## 3. Kaise banaya — kya bolna hai

- **Local LLM:** Ollama, model **qwen2.5:1.5b**, CPU-only laptop (16 GB RAM, no GPU). Temperature 0, fixed seed, JSON-schema structured output, answers cached by evidence hash (`reports/llm_cache.json`). Explain aur PDF report mein koi cloud API nahi.
- **Grounding:** LLM ko sirf alert ke facts diye jaate hain; code check karta hai ke answer mein koi IP / event ID / number aisa na ho jo facts mein nahi (unsupported → flag). Answer par label: "AI-generated – verify against the evidence".
- **Chatbot (key ke baghair):** example-based router (English + Roman Urdu), har source ek fixed **read-only** Elasticsearch query. Free-form query LLM nahi likhta.
- **Investigation agent (agentic):** 6 whitelisted read-only tools (`logon_history`, `source_ip_activity`, `host_activity`, `privilege_changes`, `user_ueba_history`, `case_lookup`), max 4 steps per incident, argument sirf wohi user/host/IP ho sakta hai jo incident evidence mein already hai (prompt-injection guard), koi tool write/block/delete nahi karta. Containment sirf dry-run (SOAR-lite) analyst decision.
- **RAG:** Okapi BM25 (pure Python) over 183 chunks: official **NIST CSF 2.0 Core (NIST CSWP 29)** + Phase 5 audit results, policies, evidence files, technical report. ISO/IEC 27001:2022 copyrighted hai, isliye sirf Annex A control numbers + short titles.
- **Evaluation (14 Dec 2026, `evaluate_ai.py`, 50 alerts, fresh cache):**
  - Unsupported IP / event ID / number: **0.0%** (run 1 baseline: 12.8% → prompt v2 ke baad 0.0%)
  - Complete answers (3 fields): **100%**, errors 0
  - Over-claim/certification wording: **0.0%**
  - Latency: mean 31.5 s, **median 31.7 s**, p95 39.9 s
  - Chatbot routing: **100%** of 17 fixed questions, lekin yeh asaan test tha. 19 Dec ko 82 naye sawalon par purana tareeqa **30/82 (36.6%)** tha, naya router pehli dafa **79/82 (96.3%)**. Sawal aur router ek hi author ke hain, is liye yeh development check hai, independent test nahi (`phase-6/reports/routing_before.json`).
  - Chatbot AI answers with unsupported details: 18.8% of 16 (zyada tar "no source cited" on RAG answers)
  - Model khud "test data" caveat sirf 16.7% likhta hai → isliye caveat code mein lagaya.
- **Aaj ki live timings (16 Dec):** facts-only chat 0.02–0.4 s; AI chat answer ~17 s (19 Dec se ginti wale jawab bina AI ke, chand second mein); Explain ~35 s; RAG answer ~30 s; dobara poochne par cached (instant).

## 4. Honest limitations (khud bata dena behtar hai)

1. **PDF report ke agent ka planner by default rule-based hai.** LLM-planned tool selection code mein hai (`SENTINEL_AGENT_LLM_PLAN=1`) lekin CPU par har planner call ~15-20 s, isliye OFF hai aur 50-alert eval mein shamil nahi. Matlab: agent tools khud chalata hai aur evidence jama karta hai, LLM us evidence ko explain karta hai.
2. **Chhota model (1.5B):** wording kabhi kabhi galat hoti hai. Aaj dekha: username `DESKTOP-839O98J\sentinel_test` ko "DESKTOP-839O98J est" likh diya; ek report mein source `::1` (localhost) ko "outside the firewall" kaha — ye galat hai. Automatic checks invented IP/number pakadte hain, lekin galat-magar-plausible sentence nahi. Isliye har AI text par "verify against evidence" label hai aur facts alag code se aate hain.
3. **Slow on CPU:** ~30 s per explanation; PDF mein sirf top 2 incidents LLM ko bheje jaate hain.
4. **RAG answers** kabhi [S#] citation nahi likhte (eval: flag), lekin retrieved passages aur source files hamesha neeche dikhte hain.
5. ISO 27001 full text corpus mein nahi (copyright). Ye official certification nahi — academic prototype.
6. Eval automatic hai (50 alerts); human expert rating nahi hui.

## 5. Supervisor ke mumkin sawal — chhote jawab

- **"Agentic kahan hai?"** → Investigate button aur Ask Sentinel (Gemini tools khud chunta hai, key ke saath). PDF report ka agent: incident lekar khud read-only tools call karta hai (max 4), har step aur result PDF Section 5 mein record hota hai. Default plan rule-based; LLM planning optional switch.
- **"LLM hallucinate kare to?"** → LLM koi decision nahi leta; facts code se; unsupported IP/ID/number check; 50-alert eval mein 0.0%; label "verify against evidence".
- **"Cloud GPT kyun nahi?"** → Ask Sentinel aur Investigate mein Gemini optional hai, naam aur IP chhupa kar. Baqi AI local hai kyun ke CNI logs sensitive hain, aur internet na ho to bhi system chalta hai.
- **"1.5B hi kyun?"** → 16 GB RAM, ELK ke saath ~96% use; no NVIDIA GPU. Bada model RAM mein fit nahi hota.
- **"RAG mein vector DB kyun nahi?"** → BM25 deterministic + explainable (score + file), corpus chhota (183 chunks), CPU par instant.
- **"Prompt injection se agent kuch delete kar de?"** → Koi write tool hai hi nahi; arguments sirf incident evidence ke entities; read-only ES account, TLS verified.
- **"Accuracy kaise naapi?"** → `evaluate_ai.py`: 50 alerts + 17 chatbot questions, automatic grounding checks; results `phase-6/reports/ai_evaluation.md`.
- **"LLM compliance score badal sakta hai?"** → Nahi. Score Phase 5 engine deta hai (79.8% readiness); LLM sirf explain karta hai.

## 6. Pre-demo checklist (subah, demo se 30 min pehle)

1. Laptop **charger par**, lid open, sleep Never.
2. **Docker Desktop** khud start karo (reboot ke baad auto-start nahi hota). Agar socket error: `powershell -ExecutionPolicy Bypass -File D:\Sentinel_AI_Project\scripts\fix_docker_stale_socket.ps1` (factory reset kabhi nahi).
3. **Ollama** chal raha ho (tray icon). Check: `ollama list` mein `qwen2.5:1.5b` ho.
4. **RAM:** Chrome ke extra tabs band; Java CICFlowMeter demo ke dauran band rakho.
5. `powershell -ExecutionPolicy Bypass -File "D:\Sentinel_AI_Project\verify_all_phases.ps1"` → FAIL=0.
6. **Login:** `https://soc.sentinel.lab` → apna user, password aur MFA code.
7. **Model warm-up:** demo se 5 min pehle chatbot mein AI ON karke ek sawal poochho (pehla call model RAM mein load karta hai, slow hota hai). Model 30 min idle ke baad unload ho jata hai (`keep_alive 30m`) — demo ke beech lamba gap ho to dobara warm karo.
8. Jo alerts Explain karne hain, unhe pehle ek dafa Explain kar lo → demo mein cached/instant (agar live dikhana ho to ek naya alert ~35 s wait).
9. **Ek waqt mein ek sawal** — chatbot busy ho to "answering another question" aata hai. PDF bhi ek waqt mein ek.
10. Backup PDF (aaj ka) aur `ai_evaluation.md` pehle se khule rakho.
