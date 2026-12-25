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
| `npm audit --omit=dev` | Ma’lum zaiflik topilmadi (2026-12-25) |
| `pip-audit` | 1 ta: `pillow 13.0.0`, CVE-2026-137940, tuzatilgan versiyasi hali yo‘q. U hisobot kutubxonalari bilan keladi. Zaif qism (ImageMath) Nazar’da chaqirilmaydi va Nazar rasm fayllarini ochmaydi |
| `security-smoke.mjs` | 11/11 |

## 2026-12-25: hamma endpoint bo‘yicha ajratish sinovi

`test_isolation_live.py` har bir marshrutni begona tashkilot, boshqa yo‘nalish, boshqa filial va har bir rol nomidan chaqiradi. Topilgan va yopilgan sizishlar (bitta tashkilot ichida, yo‘nalishlar orasida):

| Joy | Nima ko‘rinardi |
|---|---|
| Topologiya xaritasi | Incident, topilma, hujum nomlari va pentest rejalari |
| Faoliyat jurnali | Boshqa yo‘nalish yozuvlari |
| Smena topshirish | Uzilgan qurilmalar nomi |
| O‘zgarishlar | Audit nomi |

Tashkilotlar orasida sizish topilmadi. Yana: tashqi MariaDB’ga administrator hisobi bilan ulanganda `SELECT ... INTO OUTFILE` serverga fayl yoza olardi. Endi fayl, tashqi tarmoq va jarayon funksiyalari uchala SQL turida rad etiladi.

## Yangi modullar

| Tekshiruv | Natija |
|---|---|
| `/ingest`: noto‘g‘ri yoki almashtirilgan token | 401 |
| 1 MB dan katta so‘rov, buzilgan JSON, XML DOCTYPE | 413, 422, rad etiladi |
| Tashqi server ruxsat etilgan tarmoqda emas | Ulanish ochilmaydi, kalit yuborilmaydi |
| Token va kalit javobda | Qaytarilmaydi (token faqat yaratilganda bir marta) |
| O‘z so‘rovini tasdiqlash (self-healing, smena) | 403 |
| Dalil o‘zgartirilgan | SHA-256 farqi aniqlanadi va tarixga yoziladi |
| Kirish kodi ikkinchi marta | 401 |
| Hisobotdagi boshqa yo‘nalish ma’lumoti | Ruxsati yo‘q o‘quvchiga 403 |

Qolgan xavflar: SSO yo‘q; ikki bosqichli kirish ixtiyoriy, majburiy qilish sozlamasi yo‘q; Prometheus bitta tashkilotga biriktiriladi, tashkilot ichida filial bo‘yicha ajratilmaydi (shuning uchun filial xodimiga yopiq); `NAZAR_SECRET_KEY` yo‘qolsa, saqlangan parollarni qayta kiritish kerak.
