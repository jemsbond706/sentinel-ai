# Regressiya

Asos: `87a2f60` (GitHub #66).

- API endpointlar: 167 → 319, yo‘qolgani **0**.
- Sahifalar: 56 → 85, yo‘qolgani **0**.
- Eski 20 ta test to‘plami yangi kodda o‘tdi (`TEST_REPORT.md`).
- Migratsiya 041 faqat yangi jadval va bo‘sh qoldirish mumkin bo‘lgan ustun qo‘shadi. Ustun yoki jadval o‘chirilmaydi.

Ataylab o‘zgargani:

- `security_events.syslog_id` endi bo‘sh bo‘lishi mumkin: integratsiyadan kelgan hodisada syslog qatori yo‘q.
- `/topics/shifts` o‘rniga menyuda `/handover`, “Detection Rules” endi `/detections`. Eski `/defense` “Himoya qamrovi” nomi bilan qoldi.
- `/hunting` nomi “Log qidiruvi” bo‘ldi, “Tergov” yangi sahifa.

## `claude/autonomous-soc` (asos: `nazar-enterprise` 77b286f)

- API: 321 → 378 endpoint, sahifa: 85 → 90. Yo‘qolgani 0.
- Eski 20 ta suite, yo‘nalishlar, dashboard va aqlli tahlil testlari yangi kodda o‘tdi.
- Codex #73 fayllariga tegilmadi: `boards/draft.tsx`, `intelligence-browser.mjs`, `docs/CHANGELOG.md`. Shu sababli CHANGELOG yangilanmagan.

**Migratsiyalar 043–047** faqat yangi jadval, ustun va indeks qo‘shadi.

| Sinov | Natija |
|---|---|
| Bo‘sh baza, ikki marta | O‘tdi, 149 jadval |
| Avvalgi versiya bazasi (sintetik) ustiga, ikki marta | O‘tdi. Eski jadvallarning hammasida qator soni o‘zgarmadi |
| Yangi baza ustida **eski kod**: migratsiya va 58 jonli test | O‘tdi |

**Ortga qaytish:** eski SHA’ni ishga tushiring, bazani o‘zgartirish shart emas. Yangi jadvallar ishlatilmay turadi. `datacenter_engineer` rolidagi foydalanuvchilarga avval boshqa rol bering, eski kod bu rolni tanimaydi. Baribir oldin `pg_dump` oling.

Ataylab o‘zgargani: NUL belgili so‘rovga 500/503 o‘rniga 422; sahifa skriptlari nonce bilan ishlaydi (tashqi inline skript qo‘shilsa, bloklanadi).
