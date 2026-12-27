# Talablar holati

Verified: test bilan tasdiqlangan. Implemented: yozilgan, to‘liq sinalmagan. Testing: sinov davom etmoqda. In Progress: qisman. Pending: qilinmagan.

| ID | Talab | Ustuvorlik | Holat | Dalil |
|---|---|---|---|---|
| WS-1 | Yo‘nalish tanlash sahifasi | P0 | Verified | workspaces-browser 1 |
| WS-2 | To‘rtta mustaqil menyu, dashboard, xotira | P0 | Verified | workspaces-browser 2–4, 10 |
| WS-3 | Foydalanuvchiga ruxsat etilgan yo‘nalishlar | P0 | Verified | test_live, boards-browser 7 |
| UI-1 | Bir ekran, 5 KPI + 2 + 2 + jadval | P0 | Verified | VISUAL_QA_REPORT |
| UI-2 | Miltillashsiz navigatsiya | P0 | Verified | REGRESSION_REPORT |
| DB-1 | Kutubxona, builder, versiyalar, import/eksport | P0 | Verified | boards-browser 4, workspaces-browser 11 |
| DB-2 | Izohli ustuvorlik bali | P1 | Verified | test_live, boards-browser 1 |
| DB-3 | AI yordamida dashboard yaratish | P2 | Verified | test_assistant_live, intelligence-browser 12, haqiqiy model bilan CI. Faqat tayyor panellardan tanlaydi |
| NQL-1 | So‘rov tili va Discover | P0 | Verified | test_nql, boards-browser 5 |
| SR-1 | Qidiruvda eskirgan natija yo‘q, xatolar alohida | P0 | Verified | monitoring-center Q02, search-state |
| AL-1 | Alertlar sahifalashi | P1 | Verified | monitoring-center S03, workspaces-browser 12 |
| DS-1 | PostgreSQL, MariaDB, Redis, Prometheus | P1 | Verified | test_drivers_real (CI, haqiqiy serverlar) |
| DS-2 | MySQL, ClickHouse, MongoDB, VictoriaMetrics, InfluxDB, Zabbix, Grafana, Elasticsearch, OpenSearch, Loki, Graylog, REST | P2 | Verified | test_drivers_real (CI, haqiqiy serverlar) |
| DS-3 | LibreNMS, Wazuh indexer | P2 | Implemented | Haqiqiy serverda sinalmagan |
| DS-4 | MSSQL, Oracle | P2 | Pending | Sinov uchun ishlab chiqaruvchi shartnomasini egasi qabul qilishi kerak |
| ISO-1 | Har bir endpointda tashkilot, yo‘nalish, rol, filial ajratilishi | P0 | Verified | test_isolation_live (8) |
| ISO-2 | Filial xodimi aqlli tahlil sahifalarini o‘z doirasida ochadi | P1 | Verified | test_isolation_live. Digital Twin, tergov va hisobotlar filialga ajratilmagan, 403 |
| PF-1 | Bir vaqtda 20 foydalanuvchi, 1 mln hodisa | P1 | Verified | PERFORMANCE_REPORT, test_cache |
| ID-1 | Rollar, filial, tasdiqlar, audit | P0 | Verified | test_live, ROLE_MATRIX |
| ID-2 | Ikki bosqichli kirish (TOTP) | P1 | Verified | test_intelligence_live |
| ID-3 | SSO, LDAP, Active Directory | P1 | Pending | |
| RP-1 | Hisobot (chop etish, Markdown) | P1 | Verified | workspaces-browser 8 |
| RP-2 | Jadval bo‘yicha avtomatik yuborish | P2 | Pending | |
| OPS-1 | Docker bilan ishga tushirish | P0 | Verified | GitHub Actions, PR #71 |
| SAFE-1 | Mavjud funksiyalar saqlangan | P0 | Verified | FEATURE_INVENTORY |

## Uchinchi topshiriq (bo‘lim raqami bo‘yicha)

| ID | Talab | Holat | Izoh |
|---|---|---|---|
| 3-02 | Funksiya yo‘qolmasligi, backup | Verified | 0 endpoint va sahifa yo‘qoldi, `backup/before-enterprise` |
| 3-03 | Ochiq kodli loyihalar tahlili | Implemented | 34 loyiha: litsenziya tekshirilgan, API va faolligi tekshirilmagan |
| 3-04 | Integration Engine | Testing | 19 plugin, haqiqiy tashqi tizimda sinalmagan |
| 3-04b | NetFlow, IPFIX, sFlow, MQTT | Pending | |
| 3-05 | Yagona model, aktiv identifikatsiyasi | Verified | To‘liq OCSF moslik yo‘q |
| 3-06 | Purple Intelligence | Verified | |
| 3-07 | Digital Twin, simulyatsiya | Verified | Yonma-yon taqqoslash yo‘q |
| 3-08 | Investigator | Verified | Qoidalar asosida, til modelisiz |
| 3-09 | Blind Spot Detector | Verified | DHCP, DNS va katalog manbalari yo‘q |
| 3-10 | Incident Replay | Verified | |
| 3-11 | Detection Validator | Verified | Sigma’ning bir qismi |
| 3-12 | Self-Healing | Verified | 3 ta amal |
| 3-13 | Executive Briefing | Verified | 12 tur, 6 format, 4 til. Avtomatik yuborish yo‘q |
| 3-14 | AI Defense | Implemented | Avvaldan bor, bu bosqichda kengaytirilmadi |
| 3-15 | Security Passport | Verified | |
| 3-16 | Knowledge Graph | Verified | Ko‘rinishni saqlash yo‘q, JSON eksport bor |
| 3-17 | Security Score Engine | Verified | |
| 3-18 | AI Assistant | Verified | 15 mavzu. Lokal model savolni taniydi (19 savoldan 16–17 tasi), raqam va xulosani qoidalar beradi. Modelning erkin matni standart holatda o‘chiq: o‘zbekchasi sifatsiz |
| 3-19 | Proactive Intelligence | Verified | Disk prognozi faqat Prometheus bilan |
| 3-20 | O‘zgarishlar, baseline, sifat, smena, dalil, kalendar, saboqlar | Verified | |
| 3-21 | Plugin SDK | Implemented | Faqat ma’lumot manbasi turi, do‘kon yo‘q |
| 3-22 | Resurs profillari | Pending | Mavjud compose profillari ishlaydi |
| 3-23 | Enterprise talablari | In Progress | SSO, yuqori mavjudlik, oflayn paket yo‘q |
| 3-26 | 10 000 aktiv, 100 000 hodisa, tiklash | Verified | `PERFORMANCE_REPORT.md` |
| 3-27 | Codex uchun hujjatlar | Implemented | |

## To‘rtinchi bosqich: avtomatik tergov, validatsiya, Data Center (branch `claude/autonomous-soc`)

Holatlar: Verified — test bilan tasdiqlangan (sintetik ma’lumotda). Implemented — yozilgan, to‘liq sinalmagan. Partial — bir qismi bor. Pending — yo‘q.
Test nomlari: DC = `test_datacenter_live`, AP = `test_autopilot_live`, AS = `test_assurance_live`, AD = `test_adapters`, FC = `test_forecast`, ISO = `test_isolation_live`, HI = `test_hostile_input_live`, SB = `soc-browser.mjs`.
SHA: `043ff2c` DC moduli, `35ea725` tergov, `606faeb` standartlar, `7d9361e` sahifalar va 3D, `76b823d` xavfsizlik, `5aac480` tezlik.

| ID | Talab | Holat | Backend | Frontend | Migratsiya | Test | SHA | Cheklov |
|---|---|---|---|---|---|---|---|---|
| 4-01 | Audit, eski funksiyalar saqlanishi | Verified | — | — | — | eski suite’lar, `REGRESSION_REPORT` | 76b823d | |
| 4-02 | 4 yo‘nalish, beshinchisi yo‘q | Verified | `permissions.py` | `workspaces.ts` | — | workspaces-browser 12, ISO | 7d9361e | |
| 4-03 | Red Team: ruxsatli baholash hisobotlari | Verified | `pentest_import.py` | `pentest/[id]` | 046 | AD, AS | 606faeb | 9 format, namuna fayllar bilan. Skaner ishga tushirilmaydi |
| 4-04 | Standartlar katalogi, dalil va tasdiq | Verified | `assurance.py`, `standards/` | `intel/assurance.tsx` | 046 | AS, AD, SB 5 | 606faeb | Alohida jadval: 8 standart. SAMM, D3FEND, CWE, CVE, CVSS faqat havola. ISO va CIS matni yo‘q (huquq) |
| 4-05 | Avtomatik tergov, versiyalar, pauza, davom, bekor qilish | Verified | `autopilot.py`, `investigate.py` | `intel/alerts.tsx`, `cases.tsx` | 044 | AP, SB 4 | 35ea725 | |
| 4-06 | Elektr → UPS → switch → servis bitta ish, boshqa filial alohida | Verified | `autopilot.py` | ↑ | 044 | AP `test_a_power_cut_in_one_branch…` | 35ea725 | Bog‘liqlik inventarda bo‘lishi kerak |
| 4-07 | 1000 hodisa ikki marta, 2 worker: takroriy ish 0 | Verified | ↑ | — | 044 | AP `test_a_thousand_events_twice…` | 35ea725 | |
| 4-08 | Alert guruhlash, ball, SLA, rejali ish, tarix | Verified | `autopilot.py` | `intel/alerts.tsx` | 044 | AP | 35ea725 | Vaznlar haqiqiy SOC’da sozlanmagan |
| 4-09 | Copilot yangi mavzulari | Verified | `insight.py`, `assistant.py` | mavjud | — | AP, test_assistant_live | 7d9361e | 20 mavzu. Erkin matn standartda o‘chiq. Tashqi pullik AI ulanmagan |
| 4-10 | Ikkinchi fikr: lokal model, fallback | Verified | `second_look.py` | `intel/alerts.tsx` | — | AP | 35ea725 | Javob sifati baholanmagan |
| 4-11 | Raqamli dalillar, xronologiya, eksport auditi | Verified | `casework.py`, `case_report.py` | mavjud | 041, 044 | test_intelligence_live, AP | 35ea725 | Disk va xotira nusxasi tahlili yo‘q |
| 4-12 | Purple: oflayn sinov, TP/FP/FN/TN, precision, recall | Verified | `assurance.py`, `scenarios.json` | `intel/assurance.tsx` | 046 | AS, SB 5 | 606faeb | 10 ssenariy |
| 4-13 | MTTD, MTTA, MTTR | Verified | `autopilot.py` | alert guruhlari | 044 | AP | 35ea725 | Ma’lumot bo‘lmasa “—” |
| 4-14 | Integratsiyalar | Partial | `plugins/`, `exchange.py` | mavjud | — | AD | 606faeb | `INTEGRATION_MATRIX`. IRIS tayyor emas, pySigma solishtiruvi yo‘q |
| 4-15 | Data Center moduli | Verified | `datacenter.py`, `dc_protocols.py` | `intel/datacenter.tsx` | 043 | DC, AD, SB 1–2 | 043ff2c | Haqiqiy qurilmada sinalmagan |
| 4-16 | Sohalararo bog‘lash, Digital Twin | Verified | `twin.py`, `autopilot.py` | `intel/twin.tsx` | 043 | DC, AP | 043ff2c | |
| 4-17 | Prognozlar | Verified | `forecast.py` | Data Center › Prognoz | 045 | FC, AP | 35ea725 | Chiziqli usul |
| 4-18 | 3D: zal, topologiya, twin, dashboard paneli | Verified | `boards.py` | `viz/`, `boards/bars3d.tsx` | — | SB 1–3 | 7d9361e | WebGL bo‘lmasa 2D |
| 4-19 | Yangi rol, huquqlar kengaymasligi | Verified | `permissions.py` | — | — | test_permissions, ISO | 043ff2c | |
| 4-20 | Rol olinsa sessiya va kesh yangilanishi | Verified | `iam.py`, `cache.py` | — | — | test_live, ISO | oldingi | |
| 4-21 | Vazifalar jadvali | Verified | `schedule.py` | Vazifalar jadvali | 044 | AP, SB 4 | 35ea725 | Hisobot qoralama bo‘lib tayyorlanadi, yuborilmaydi |
| 4-22 | Hisobotlar | Verified | `briefing.py`, `documents.py` | mavjud | — | AP | 7d9361e | |
| 4-23 | 1366×768 va 1920×1080, scrollsiz, takror so‘rovsiz | Verified | — | — | — | SB 6 | 5aac480 | 9 asosiy sahifa. Uzun ro‘yxatli eski sahifalar (masalan `/monitoring`, `/topology`) scroll qiladi |
| 4-24 | Oq chaqnash yo‘qligi | Verified | — | — | — | SB 7 | 5aac480 | |
| 4-25 | Birinchi ekranda 5 ta ustuvor ish, qamrov, yangilik | Verified | `pulse.py`, `priority.py` | `boards/pulse.tsx` | — | OR `test_the_first_dashboard_says…`, SB 8 | 4e7e358 | 768 px balandlikda jadval 2 qatordan sahifalanadi |
| 4-26 | Tezlik P50/P95/P99 | Verified | — | — | — | `scripts/bench_http.py` | 5aac480 | Sintetik, 2 yadro |
| 4-27 | Yengil profil | Implemented | — | — | — | `docker compose config` | 76b823d | Kichik serverda ishga tushirilmagan |
| 4-28 | Migratsiya: bo‘sh va avvalgi baza, ortga qaytish | Verified | `migrations/` | — | 043–046 | `REGRESSION_REPORT` | 5aac480 | |
| 4-29 | O‘zini xavfsizlik tekshiruvi | Verified | `auth.py`, `activity.py`, `main.py` | `proxy.ts` | — | HI, ISO, security-smoke | 76b823d | Mustaqil pentest emas |
| 4-30 | O‘lchov vaqti va so‘rov vaqti alohida | Verified | `dc_protocols.py`, `datacenter.py` | `intel/datacenter.tsx` | 047 | OR = `test_origin_live` | 4e7e358 | Faqat vaqt beradigan manbalar uchun |
| 4-31 | Sintetik va real telemetriya ajratilishi | Verified | `datacenter.py`, `autopilot.py`, `forecast.py`, `briefing.py`, `insight.py` | `intel/*` | 047 | OR, SB 4, 9 | 4e7e358 | Dashboard panellari va Ballar’da demo hali birga |
| 4-32 | AI faqat yuborilgan dalilga tayanishi | Verified | `second_look.py` | `intel/alerts.tsx` | — | OR, SB 4 | 4e7e358 | |
| 4-33 | Filial bo‘yicha Data Center va alertlar | Verified | `permissions.py`, `autopilot.py`, `datacenter.py` | `intel/alerts.tsx` | — | OR | 4e7e358 | Tergov yopiq |

## Beshinchi bosqich: Purple Team Labs (PR #84, branch `feat/nazar-purple-team-labs`)

Holatlar: **TESTED** — avtomatik test bilan tasdiqlangan (sintetik ma’lumotda, CI). **IMPLEMENTED** — yozilgan, test qisman. **PARTIAL** — bir qismi bor. **PENDING** — yo‘q. **REAL VERIFICATION REQUIRED** — sintetikda o‘tgan, haqiqiy vosita yoki qurilmada tekshirilmagan.
Testlar: PL = `test_purple_lab`, PLL = `test_purple_lab_live`, FA = `test_file_intel_ai`, PT = `scripts/purple-lab.test.mjs`. SHA: `fa529aa`, `aac9e6c`.

| ID | Talab | Holat | Backend | Frontend | Migr. | Test | Cheklov |
|---|---|---|---|---|---|---|---|
| 5-01 | Audit, mavjud modullarni qayta ishlatish, 4 workspace | TESTED | — | `workspaces.ts` | — | PT | |
| 5-02 | File Intelligence: tur, MIME, xesh, imzo, e-mail, ELF | TESTED | `file_intel.py` | `file-intel.tsx` | — | PL, PLL | Authenticode faqat mavjudligi, ishonch zanjiri tekshirilmaydi |
| 5-03 | Indikator / statik dalil / tasdiqlangan hodisa ajratilishi | TESTED | `file_intel.conclude` | ↑ | — | PL, PLL | |
| 5-04 | “Ma’lumot yuborildi” avtomatik da’vo qilinmasligi | TESTED | ↑, `file_ai.py` | ↑ | — | PL, FA | |
| 5-05 | Purple Team Labs: ssenariy, replay, scorecard, heatmap | TESTED | `purple_engine.py`, `purple_lab.py` | `purple-lab.tsx` | 048 | PL, PLL | Bitta ssenariy |
| 5-06 | VMware/Ubuntu laboratoriya kontsepsiyasi, izolyatsiya | IMPLEMENTED | — | — | — | — | Hujjat: `PURPLE_TEAM_LABS.md` |
| 5-07 | Nmap, Caldera, Metasploit — faqat import | TESTED | `lab_imports.py` | ↑ | 048 | PL, PLL | Nuclei importi yo‘q (PENDING) |
| 5-08 | E2E “Suspicious Web Server Activity” (3 bosqich) | TESTED | `purple/suspicious-web-server.json` | ↑ | — | PL, PLL | |
| 5-09 | Suricata, Wazuh, auditd, Sysmon normalizatsiyasi | TESTED | `telemetry.py` | — | — | PL | Haqiqiy sensor loglarida sinalmagan |
| 5-10 | Detection Engineering Center: versiya, diff, rollback, audit | TESTED | `rule_center.py` | `rule-center.tsx` | 048 | PLL | |
| 5-11 | Ikkinchi ekspert tasdig‘i va regressiyasiz faollashmaslik | TESTED | ↑ | ↑ | — | PLL | |
| 5-12 | Sigma konvertatsiyasi (backend holati alohida) | PARTIAL | `rule_formats.sigma_backends` | ↑ | — | PL | sigma-cli bilan aylantirilmaydi |
| 5-13 | Wazuh XML va Suricata mosligi | REAL VERIFICATION REQUIRED | `rule_formats.py` | — | — | PL | Til qism-to‘plami |
| 5-14 | AI Detection Engineer qoralamalari | TESTED | `purple_engine.propose` | ↑ | — | PLL | Qoidaviy, til modelisiz |
| 5-15 | Scorecard: TP/FP/FN/TN, precision, recall, MTTD, N/A | TESTED | `purple_engine.py` | ↑ | — | PL | |
| 5-16 | IOC katalogi va STIX 2.1 | TESTED | `ioc_catalog.py` | `ioc-catalog.tsx` | 048 | PL, PLL | Tashqi lookup yo‘q (ataylab) |
| 5-17 | Integratsiya holat yorliqlari | TESTED | `purple_lab.INTEGRATIONS` | ↑ | — | PLL | |
| 5-18 | UI: UZ/RU/EN, 1366×768, mobil, heatmap, timeline | IMPLEMENTED | — | `purple-lab.tsx`, `words-purple.ts` | — | PT, build | Brauzer testlari yozilmagan |
| 5-19 | Hisobotlar JSON/CSV/PDF/HTML | TESTED | `purple_lab.report` | ↑ | — | PLL | |

## Oltinchi bosqich: File Intelligence AI, korpus, P0 (branch `feat/nazar-file-intel-ai`)

| ID | Talab (topshiriq bo‘limi) | Holat | Backend | Frontend | Test | Cheklov |
|---|---|---|---|---|---|---|
| 6-01 | §1 Audit: PR’lar, Codex fayllari bilan to‘qnashmaslik | IMPLEMENTED | — | — | — | Codex #75–82 fayllariga tegilmadi |
| 6-02 | §2 Skript tili, importlar, obfuskatsiya, shifrlash belgilari | TESTED | `file_deep.py` | `file-intel.tsx` | FA | Python, JS, PowerShell, Bash, HTML/XML/JSON aniqlanadi |
| 6-03 | §2 Ichma-ich arxivlar, chuqurlik/vaqt/yozuv chegaralari, zip-bomba | TESTED | `file_deep.py` | ↑ | FA | RAR va 7z o‘qilmaydi: “qo‘llab-quvvatlanmaydi” deb ko‘rsatiladi |
| 6-04 | §2 EXE/DLL, ELF kutubxonalari | IMPLEMENTED | `malware._parse_pe`, `file_deep.libraries` | ↑ | FA | ELF uchun satrlardan (dinamik jadval o‘qilmaydi) |
| 6-05 | §2 IOC katalogi bilan lokal solishtirish | TESTED | `ioc_catalog.local_matches` | ↑ | PLL | |
| 6-06 | §2 Lokal ClamAV adapteri, yolg‘on “toza” yo‘q | TESTED | `clamav.py` | ↑ | FA, PLL | Haqiqiy clamd bilan REAL VERIFICATION REQUIRED |
| 6-07 | §2 YARA sintetik regressiya korpusi | TESTED | `purple/yara-corpus/`, `rule_center.yara_regression` | `rule-center.tsx` | FA, PLL | 10 ta inert namuna |
| 6-08 | §3 AI Gateway/Ollama orqali tahlil, evidence ID, niqoblash, fallback | TESTED | `file_ai.py` | `file-intel.tsx` | FA, PLL | Model javobi faqat koddan; sifati haqiqiy modelda baholanmagan (REAL VERIFICATION REQUIRED) |
| 6-09 | §3 Uzatish faqat monitoring loglari bilan tasdiqlanishi | TESTED | `file_ai.TRANSFER` | ↑ | FA | Firewall/proxy loglari bilan bog‘lash PENDING |
| 6-10 | §4 Purple Labs: pause/resume/rewind, OWASP/ASVS xaritasi, Nuclei, firewall/DNS ssenariylari | PENDING | — | — | — | Keyingi bosqich |
| 6-11 | §5 Sigma konvertatsiyasi, vendor mosligi | PARTIAL | — | — | — | 5-12, 5-13 ga qarang |
| 6-12 | §6 Autonomous SOC (dedup, korrelyatsiya, SLA, smena, RAG) | PARTIAL | mavjud (4-05…4-13) | mavjud | mavjud | Bu bosqichda o‘zgartirilmadi; IRIS, OCSF to‘liq emas |
| 6-13 | §6 Telegram RBAC va tasdiq | PENDING | — | — | — | |
| 6-14 | §7 System monitoring, Data Center, topologiya | PARTIAL | mavjud (4-15…4-18) | mavjud | mavjud | Codex #79–81 ochiq; haqiqiy qurilmada REAL VERIFICATION REQUIRED |
| 6-15 | §8 Oflayn imzolangan litsenziya manifesti, tariflar, kvotalar | PENDING | — | — | — | |
| 6-16 | §9 4 workspace, dashboard builder, tillar | PARTIAL | mavjud | mavjud | mavjud | Bu bosqichda o‘zgartirilmadi |
| 6-17 | §10 P0: IOC `incident_id` tashkilotga mosligi | TESTED | `ioc_catalog.own_incident` | — | PLL | |
| 6-18 | §10 P0: parallel replay va retest izchilligi | IMPLEMENTED | `purple_lab.stored` (advisory lock) | — | — | Parallel live test yozilmagan |
| 6-19 | §10 P0: NUL baytlar 503 o‘rniga 422 | TESTED | `common.Text` | — | FA, PLL | Barcha API matn maydonlariga ta’sir qiladi |
| 6-20 | §10 P0: audit kategoriyalari egasi | TESTED | `activity.py` | — | `test_activity` | |
| 6-21 | §11 SBOM, backup/restore, majburiy skiplar | PARTIAL | — | — | — | Codex #77–79 ochiq; takrorlanmadi |
| 6-22 | §12 Lokal Docker/WSL2 sinovi | PENDING | — | — | — | Bu kompyuterda Docker yo‘q; faqat CI compose job |
| 6-23 | §13 Yakuniy QA va Codex handoff | IMPLEMENTED | — | — | CI | `CODEX_REVIEW_HANDOFF.md` |
