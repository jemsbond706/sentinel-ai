# Codex tekshiruvi uchun topshirish hujjati

Branch: `nazar-enterprise` (PR #71, draft). Asos: `87a2f60`. Tiklash nuqtasi: `backup/before-enterprise` tegi.

## Review #01

| Topilma | Holati | Tuzatish | Test |
|---|---|---|---|
| Dashboard Builder (PR #58) lokal versiyada yo‘q | Commit `ac5c1e4` branch tarixida bor. Widgetlari yangi builderga o‘tkazildi, eski API saqlangan | `app/boards/*`, `boards.py`, `custom_dashboards.py` | workspaces-browser 11, boards-browser 4 |
| Yo‘nalishlar aralashadi (ZoneSwitch, qidiruv, sevimlilar, so‘nggilar) | Tasdiqlandi, tuzatildi | `workspaces.ts`, `shell/*`, `discover.py` | workspaces-browser 3, 4, 5, 10 |
| Alertlar ro‘yxati sahifani cho‘zadi | Tasdiqlandi, tuzatildi: qat’iy balandlik, sahifa raqami, jami, to‘liq ekran, hammasini ko‘rish | `monitoring/SignalFeed.tsx`, `monitoring/model.ts` | monitoring-center S03, workspaces-browser 12 |
| 60 ta monitoring unit testi | Saqlandi, 2 ta qo‘shildi | `scripts/monitoring-overview.test.mjs` | hammasi o‘tadi |

## Review #02

| Topilma | Holati | Tuzatish | Test |
|---|---|---|---|
| Eski so‘rov natijasi yangi matn ostida qoladi | Tasdiqlandi, tuzatildi. Javob matn, sessiya, yo‘nalish va urinish kalitiga bog‘langan. Kalit mos kelmasa, qator ham, Enter ham ishlamaydi | `shell/search-state.ts`, `shell/use-search.ts` | search-state 1–3, Q02 1–2 |
| API xatosi “Natija yo‘q” bo‘lib ko‘rinadi | Tasdiqlandi, tuzatildi: 401, 403, 409, 502, 503, 504 alohida | `api/search/route.ts`, `session.ts` | search-state 4–5, Q02 3–5 |
| Backend matni foydalanuvchiga chiqishi mumkin | Javobda faqat `{error: kod}` | `api/search/route.ts` | Q02 4 |
| Sessiya ajratilishi | Saqlandi va umumiy qidiruvga ham kengaytirildi (`X-Session-Scope`, 409) | `api/nz/[...path]/route.ts` | Q02 6 |

## Tuzatish davomida topilgan boshqa xatolar

- Yozuvdan keyin sahifalar 20 soniyagacha eski ma’lumot ko‘rsatardi. `inventoryRequest` endi har yozuvdan keyin keshni bekor qiladi.
- Dashboardni saqlash uni System yo‘nalishiga ko‘chirib yuborardi.
- `/logs`, `/threat-map` va `/blue` da React hydration xatosi bor edi.

## Uchinchi bosqich: Security Intelligence (28 bo‘limli topshiriq)

Kod, sahifa, API, jadval, ruxsat va testlar jadvali: `FEATURE_INVENTORY.md`, oxirgi bo‘lim. Talablar holati: `MASTER_REQUIREMENTS.md`.

**Tekshirishni shu joylardan boshlash foydali:**

1. `engine.py`, `/ingest/{id}`: ochiq endpoint. Token, 1 MB chegara, daqiqasiga 300 so‘rov, XML DOCTYPE taqiqi.
2. `purple.py: limited()`, `briefing.py: readable()`, `passport.py: build()`: boshqa yo‘nalish ma’lumoti sizib chiqmasligi.
3. `sigma.py`: regex xavfsizligi (`safe_regex`) va `Glob` tezligi.
4. `healing.py`: ruxsat etilgan amallar ro‘yxati, ikkinchi odam tasdig‘i, ortga qaytarish.
5. `mfa.py`, `auth.py: login`: kod bir marta ishlashi, urinishlar limiti.
6. `passport.py: resolve()`: manzil boshqa qurilmaga o‘tganda aralashib ketmasligi.
7. `migrations/041_intelligence.sql`: eski bazada qayta bajarilishi.

Test natijalari: `TEST_REPORT.md`. Tezlik: `PERFORMANCE_REPORT.md`. Ma’lum muammolar: `KNOWN_ISSUES.md`. Bajarilmagan ishlar: `REMAINING_TASKS.md`. O‘zgargan fayllar: `git diff --stat 87a2f60..nazar-enterprise`.

## PR #72 va keyingi bosqich

PR #72 ning ikkala commiti (`ec6da3f`, `9a7cb9e`) muallifi saqlangan holda olindi: `d927ca4`, `81729ba`. CI’dagi takroriy qadam bitta qilindi va o‘tkazib yuborilgan test endi xato hisoblanadi. #67–#69 funksiyalari avvaldan bor. #70 g‘oyasi (tugmalar rolga mos) yangi builderda tekshirildi: boards-browser 7. Hech bir PR merge qilinmadi.

Talablar inventari, commit, fayl va cheklovlar: `REQUIREMENTS_INVENTORY.md`.

## `claude/autonomous-soc` (PR #74, draft, asos `nazar-enterprise` 77b286f)

Talablar, fayl, test va SHA: `MASTER_REQUIREMENTS.md`, to‘rtinchi bosqich. O‘zgargan fayllar: `CHANGED_FILES.md`.

**Ko‘rishni shu joylardan boshlash foydali:**

1. `autopilot.py: relation(), find(), Groups`: nima birlashadi. IP yoki vaqt yolg‘iz o‘zi yetmaydi.
2. `autopilot.py: fresh_signals(), correlate()`: hodisa raqami bir marta olinishi, bo‘laklar, kech kelgan yozuv.
3. `autopilot.py: visible()`: boshqa modul signali o‘quvchiga ko‘rinmasligi.
4. `assurance.py: save(), approve_record()`: ruxsatnoma, o‘z ishini tasdiqlamaslik, qoida o‘zgarsa tasdiq eskirishi.
5. `dc_protocols.py`: ruxsat etilgan tarmoq va yozish funksiyasi yo‘qligi.
6. `apps/web/proxy.ts`: nonce CSP. `auth.py: refuse_nul()`.
7. `app/viz/space.tsx`: xotirani bo‘shatish, WebGL yo‘qligi.

Band fayllar (#73) o‘zgartirilmadi. #72 avvalroq olingan, #67–#70 funksiyalari asosda bor.

QA P1 topilmalariga javob (sabab, tuzatish, test, SHA): `QA_P1_RESPONSE.md`.

## `feat/nazar-file-intel-ai` (asos `feat/nazar-purple-team-labs`, PR #84 ustiga)

Tekshirish uchun eng muhim joylar:

1. `apps/api/sentinel_api/file_ai.py` — `problem()` modeldan kelgan javobni rad etadigan barcha holatlar; `MASKS` (e-mail, uy
   katalogidagi foydalanuvchi nomi, parol/token qiymatlari, Telegram bot tokeni, 20+ belgili qiymatlar, URL query). Fayl matni
   `<<<DATA … DATA>>>` ichida beriladi va `>>>`/`<<<` belgilar olib tashlanadi.
2. `file_deep.py` — barcha regexlar 10 MiB dushman kiritmada chiziqli bo‘lishi kerak; `Budget` 5 s; ichki zip 4 MiB, 2 daraja, 500 yozuv, siqish nisbati 100.
3. `clamav.py` — manzil faqat muhit o‘zgaruvchisidan (foydalanuvchi bera olmaydi); javob bo‘lmasa “unavailable”.
4. `ioc_catalog.own_incident` va `local_matches` — tashkilot chegarasi.
5. `common.Text` NUL taqiqi global: boshqa modullarda ko‘p qatorli matn hali qabul qilinishini tekshiring.
6. `rule_center.yara_regression` — korpusda TP>0 va FP=0 bo‘lmasa qoida faollashtirilmaydi.

Tekshirilmagan: haqiqiy clamd, haqiqiy Ollama modeli javob sifati, lokal Docker Compose (bu kompyuterda Docker yo‘q).
Windows’da 6 ta eski test (activity log rotation, SIGTERM, knowledge PDF subprocess) avvalgi commitda ham yiqiladi; Linux CI’da o‘tadi.
