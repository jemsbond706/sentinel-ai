# Test hisoboti

2026-12-25, lokal muhit (Linux, 2 yadro, PostgreSQL, Redis, Chromium). GitHub Actions ham o‘tdi (PR #71): Docker Compose’da hamma konteyner ishga tushdi, smoke, brauzer va jonli baza testlari bajarildi. Windows va WSL2’da alohida sinalmagan.

| Guruh | Natija |
|---|---|
| API unit | 549 test: 492 o‘tdi, 57 tasi jonli bazasiz o‘tkazib yuborildi, xato yo‘q |
| API jonli PostgreSQL va Redis (`test_live`, `test_intelligence_live`, `test_assistant_live`, `test_isolation_live`) | Hammasi o‘tdi (77 test) |
| Haqiqiy tashqi serverlar (`test_drivers_real`, 3 guruh) | 11/11 har guruhda |
| Web unit | 118/118 |
| Monitoring markazi (Codex #01, #02, #72 bilan) | 73/73, 0 skip |
| Yo‘nalishlar | 12/12 |
| Dashboard va builder | 8/8 |
| Aqlli tahlil sahifalari | 13/13 |
| Eski 20 ta suite (smoke, brauzer, xavfsizlik) | 67 o‘tdi, 0 xato, 1 tasi o‘tkazildi (screenshot sozlamasi) |
| tsc, eslint, ruff, build | Toza |

## Topshiriqdagi maxsus holatlar

| Holat | Qayerda |
|---|---|
| Takroriy aktiv, ziddiyatli telemetriya | `test_identity_never_merges…`, `test_reading_devices_from_a_real_server` |
| Yo‘q manba, ishlamagan integratsiya, qayta ulanish | `test_unknown_is_never_counted…`, `test_reading_devices…` |
| Tashkilot va yo‘nalish ajratilishi | `test_a_foreign_record_looks_missing`, `test_the_other_workspace_does_not_leak` |
| Hisobot raqami = baza raqami | `test_a_briefing_agrees_with_the_database…` |
| Kechikkan API, uzilgan aloqa | monitoring-center Q02 |
| Ikki bosqichli kirish | `test_sign_in_with_a_second_factor`; brauzerda qo‘lda to‘liq o‘tildi |
| Zaxira va tiklash | `pg_dump` → yangi baza → migratsiya: 6041 hodisa va barcha sonlar mos |
| Eski versiyadan yangilash | `87a2f60` bazasi → yangi migratsiya ikki marta: ma’lumot saqlandi |

## Test topgan xatolar (tuzatilgan)

- Sigma’dagi `*` belgisi uzun matnda 105 soniyagacha qotardi. Endi vaqt matn uzunligiga chiziqli bog‘liq.
- “Yo‘q” so‘zi kirillga “Ё‘қ” bo‘lib o‘girilardi.
- `023` migratsiyasi har ishga tushishda eski cheklovni qaytarar va import qilingan topilmalarda yiqilar edi.
- Qurilma turi “Server” o‘rniga “Server o‘chishi” deb chiqardi.

## 2026-12-26: `claude/autonomous-soc`

Lokal: Linux, 2 yadro, PostgreSQL 16, Redis, Chromium. Hammasi sintetik ma’lumot.

| Guruh | O‘tdi | Xato | O‘tkazildi | Izoh |
|---|---|---|---|---|
| API unit | 522 | 0 | 146 | Jami 668. O‘tkazilganlari jonli baza yoki tashqi server talab qiladi, pastda alohida |
| API jonli baza (8 modul) | 134 | 0 | 0 | |
| Web unit | 119 | 0 | 0 | |
| Eski suite’lar (20 ta) | 66 | 0 | 2 | experience: screenshot sozlamasi; syslog: lokal muhitda yo‘q, CI’da bor |
| Yo‘nalishlar / dashboard / aqlli tahlil | 12 / 8 / 13 | 0 | 0 | |
| Yangi: 3D, tergov, Data Center | 8 | 0 | 0 | `soc-browser.mjs` |
| tsc, eslint, ruff, build | toza | | | |

Sinov davomida tuzatilgan o‘z xatolarim: brauzer testidagi mavjud bo‘lmagan `/uz/system` manzili (tekshiruv bo‘sh o‘tardi), CI’da NUT testi o‘tkazib yuborilishi.

GitHub Actions, `c96ee95`: 9 ta ishning hammasi passed (api, web, compose, dependencies, servers ×3, model ×2). Failed, skipped, cancelled, pending: 0. Haqiqiy NUT va SNMP serverlari CI’da ham ishladi.

## 2026-12-26: QA P1 tuzatishlari (`3574c5c`)

| Guruh | O‘tdi | Xato | O‘tkazildi |
|---|---|---|---|
| API unit | 522 | 0 | 166 (jonli baza yoki tashqi server kerak) |
| API jonli baza, 9 modul | 154 | 0 | 0 |
| Shundan yangi: `test_origin_live` | 20 | 0 | 0 |
| Web unit | 119 | 0 | 0 |
| Brauzer: yo‘nalishlar / dashboard / tahlil / yangi | 12 / 8 / 13 / 10 | 0 | 0 |
| Eski 20 suite | 66 | 0 | 2 |

GitHub Actions `3574c5c`: 9 ta ishning hammasi passed. Failed, skipped, cancelled, pending: 0.
