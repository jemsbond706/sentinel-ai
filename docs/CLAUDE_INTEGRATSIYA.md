# Claude integratsiyasi: aqlli model tanlash (Sprint 7)

Sentinel AI’da Claude (Anthropic API) ixtiyoriy tashqi AI provayderi sifatida ulangan. Har bir so‘rov uchun vazifaning muhimligiga qarab model avtomatik tanlanadi: muhim joylarda **Claude Opus 5.5**, qolganlarida arzonroq **Sonnet 5.5** yoki **Haiku 5.5**.

## Model tanlash qoidasi

| Daraja | Model | Effort | Qachon |
| --- | --- | --- | --- |
| critical | `claude-opus-5-5` | high | Kritik va yuqori darajali hodisani tushuntirish; tergov, hisobot, reja, ildiz sabab haqidagi savollar; real kritik/yuqori hodisa ochiq paytdagi har qanday savol |
| standard | `claude-sonnet-5-5` | medium | O‘rta darajali hodisa; 60 belgidan uzun umumiy savollar |
| fast | `claude-haiku-5-5` | low | Past darajali hodisa; qisqa savollar; tasniflash |

Qoida `apps/api/sentinel_api/claude.py` dagi `route()` funksiyasida. Uni boshqa loyihalarga ham ko‘chirish mumkin: modul faqat Python standart kutubxonasidan foydalanadi.

Narxlar (USD / 1M token, kirish / chiqish): Opus 5.5 — $4 / $20, Sonnet 5.5 — $2 / $10, Haiku 5.5 — $0.10 / $0.50 (100 000 tokendan katta promptlarda $0.50 / $2.50). Manba: https://platform.claude.com/docs/en/about-claude/pricing (2026-12 holatiga tekshirilgan). Narxlar o‘zgarsa, `PRICES` jadvalini yangilang.

Taxminiy narx (sintetik test so‘rovi: ~1 500 token kirish, ~800 token chiqish): Opus ≈ $0.02, Haiku ≈ $0.0005 bir so‘rov uchun. Real hajm modelning fikrlash (thinking) tokenlariga bog‘liq — haqiqiy sarf AI sahifasida ko‘rinadi.

## Byudjet va nazorat

- Har bir tashkilot uchun oylik byudjet (standart $15). Sarf har so‘rovdan keyin API javobidagi `usage` bo‘yicha hisoblanadi va `ai_usage` jadvaliga yoziladi.
- Byudjetning 80% idan keyin so‘rov bir pog‘ona arzon modelga o‘tadi (Opus → Sonnet → Haiku).
- 100% da Claude to‘xtaydi; Ollama sozlangan bo‘lsa u, aks holda o‘rnatilgan oflayn tahlil ishlaydi.
- 429/5xx/529 xatolarida bir marta qayta uriniladi, so‘ng zaxira provayderga o‘tiladi.
- So‘rovlar tashkilot uchun daqiqasiga 30 ta bilan cheklangan.
- Tizim prompti keshlanadi (prompt caching), takroriy so‘rovlarda kirish narxi pasayadi.

## Maxfiylik

Claude faqat admin **rozilik** belgisini qo‘yganidan keyin ishlaydi (vaqt va admin yoziladi). Yuborishdan oldin:

- ichki (xususiy) IP manzillar → `[HOST-1]`;
- qurilma nomlari va SNMP sysName → `[ASSET-1]`;
- login qilgan foydalanuvchi nomlari → `[USER-1]`, e-pochta → `[EMAIL-1]`;
- `password=`, `community=`, `token=`, `api_key=` kabi qiymatlar → `[SECRET]`.

Ommaviy hujumchi IP manzillari tahdil konteksti sifatida qoladi. Javobdagi belgilar foydalanuvchiga ko‘rsatishdan oldin asl qiymatlarga qaytariladi. API kaliti faqat serverdagi `.env` da saqlanadi va brauzerga yuborilmaydi.

## Yoqish

1. https://platform.claude.com da API kalit yarating va kredit qo‘shing.
2. `.env`: `ANTHROPIC_API_KEY=sk-ant-...` (Git’ga qo‘shmang). Stekni qayta ishga tushiring.
3. **AI tahlil** sahifasida rejimni “Claude” ga o‘tkazing, rozilik belgisini qo‘ying, oylik byudjetni kiriting va saqlang.
4. SOC sahifasida hodisa uchun “AI bilan tushuntirish” ni bosing — javob yonida model, effort va narx ko‘rinadi.

## Sinov

`tests/mock_anthropic.py` — Anthropic Messages API’ning lokal o‘rnini bosuvchi server. Testlar va qo‘lda sinov unga `ANTHROPIC_BASE_URL=http://127.0.0.1:8765` orqali ulanadi, shuning uchun hech qanday pullik chaqiruv bo‘lmaydi.
