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
