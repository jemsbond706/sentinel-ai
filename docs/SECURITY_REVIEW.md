# Xavfsizlik ko‘rigi

O‘z kodimizni o‘zimiz ko‘rib chiqdik. Mustaqil pentest o‘tkazilmagan.

| Tekshiruv | Natija |
|---|---|
| Matritsada yo‘q endpoint | 403, `permission_unmapped` |
| Boshqa tashkilot ma’lumoti | Ko‘rinmaydi (jonli test) |
| Filial doirasi | Faqat o‘z filiali va pastdagilar |
| Yopiq yo‘nalish | API 403 qaytaradi |
| SQL in’yeksiya | NQL daraxtga ajratiladi, qiymatlar parametr bo‘lib ketadi |
| SSRF | Manba manzili ruxsat etilgan tarmoqda bo‘lishi shart |
| Tashqi manbaga yozish | Rad etiladi (`DELETE` sinab ko‘rildi) |
| Sessiya almashsa | Eski ekran yopiladi. Ctrl+K qidiruvi, jumladan umumiy ma’lumot qidiruvi, 409 oladi |
| CSV in’yeksiya | `= + - @` bilan boshlangan katak zararsizlantiriladi |
| `npm audit --omit=dev`, `pip-audit` | Ma’lum zaiflik topilmadi (2026-12-25) |
| `security-smoke.mjs` | 11/11 |

Qolgan xavflar: MFA yo‘q; Prometheus bitta tashkilotga biriktiriladi, tashkilot ichida filial bo‘yicha ajratilmaydi (shuning uchun filial xodimiga yopiq); `NAZAR_SECRET_KEY` yo‘qolsa, saqlangan parollarni qayta kiritish kerak.
