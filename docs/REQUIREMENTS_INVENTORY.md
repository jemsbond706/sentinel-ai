# Verified bo‘lmagan talablar inventari

2026-12-25 holati `3ce5bd2` commitidagi hujjatdan olindi va kod bilan solishtirildi. Verified faqat avtomatik sinovdan o‘tganda qo‘yilgan.

| ID | Talab | Edi | Bo‘ldi | Commit | Fayl | Sinov | Qolgan cheklov |
|---|---|---|---|---|---|---|---|
| DB-3 | AI yordamida dashboard | Pending | Verified | `a56c10d` | `assistant.py`, `boards/draft.tsx` | test_assistant_live, intelligence-browser 12, CI model | Faqat tayyor panellar |
| DS-2 | 12 ta manba turi | Implemented | Verified | `a56c10d`, `d3bcb09` | `drivers.py`, `scripts/ci/real-servers.sh` | test_drivers_real: 11/11, uch guruh | Redis, InfluxDB, Zabbix, Grafana, Loki, Graylog: faqat ulanish |
| DS-3 | LibreNMS, Wazuh indexer | Implemented | Implemented | — | `drivers.py` | Yo‘q | Haqiqiy server kerak |
| DS-4 | MSSQL, Oracle | — | Pending | — | — | — | Litsenziya shartini egasi qabul qilishi kerak |
| ID-3 | SSO, LDAP, AD | Pending | Pending | — | — | — | Qilinmagan |
| RP-2 | Jadval bo‘yicha hisobot yuborish | Pending | Pending | — | — | — | Qilinmagan |
| 3-03 | Ochiq kodli loyihalar tahlili | Implemented | Implemented | — | hujjat | Qo‘lda | API va faollik tekshirilmagan |
| 3-04 | Integration Engine | Testing | Testing | — | `engine.py` | Namuna bilan | 15 plugin haqiqiy mahsulotda sinalmagan |
| 3-04b | NetFlow, IPFIX, sFlow, MQTT | Pending | Pending | — | — | — | Qilinmagan |
| 3-14 | AI Defense | Implemented | Implemented | — | `ai_defense.py` | ai-defense-smoke | Bu bosqichda o‘zgarmadi |
| 3-18 | AI Assistant | Implemented | Verified | `365f1c1`, `b57da96` | `assistant.py`, `insight.py`, `intel/desk.tsx` | test_assistant_live 13, haqiqiy model 16–17/19 | 15 mavzu; erkin matn o‘chiq |
| 3-21 | Plugin SDK | Implemented | Implemented | — | `plugins/` | test_intelligence_rules | Faqat ma’lumot manbasi turi |
| 3-22 | Resurs profillari | Pending | Pending | — | — | — | Qilinmagan |
| 3-23 | Enterprise talablari | In Progress | In Progress | — | — | — | SSO, yuqori mavjudlik yo‘q |
| 3-27 | Codex uchun hujjatlar | Implemented | Implemented | shu commit | `docs/` | Havola qilingan fayl va testlar borligi tekshirildi | |

## Shu bosqichda qo‘shilgan talablar

| ID | Talab | Holat | Commit | Fayl | Sinov |
|---|---|---|---|---|---|
| ISO-1 | Har bir endpointda ajratish | Verified | `365f1c1` | `permissions.py`, `topology.py`, `activity.py`, `casework.py` | test_isolation_live 8/8 |
| ISO-2 | Filial doirasi | Verified | `365f1c1` | `passport.py`, `coverage.py`, `purple.py`, `insight.py` | test_isolation_live |
| PF-1 | Tezlik | Verified | `365f1c1`, `2977881` | `cache.py`, `042_scale.sql` | test_cache 10/10, PERFORMANCE_REPORT |
| PG-1 | PostgreSQL ulanish testi izolyatsiyada | Verified | `a56c10d` | `ci.yml` | boards-browser 8, alohida sintetik baza |
| CX-72 | PR #72 tuzatishlari | Verified | `d927ca4`, `81729ba` | `page.tsx`, `AppShell.tsx`, `ci.yml` | monitoring-center 73, 0 skip |
