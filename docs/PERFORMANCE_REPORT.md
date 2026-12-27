# Tezlik

## 2026-12-27, RC1: ulanishlar havzasi va syslog

Muhit: 2 yadro, 8 GB. PostgreSQL 16, Redis, API va yuklama generatori bitta mashinada, haqiqiy HTTP. Sintetik ma’lumot. Qayta o‘lchash: `scripts/bench_load.py`, `scripts/bench_http.py`.

20 foydalanuvchi, 15 manzil, 1200 so‘rov, har holatda xato javob 0:

| Hajm (qurilma / hodisa / log) | Havza | So‘rov/s | P50 | P95 | P99, ms |
|---|---|---|---|---|---|
| 100 / 1 000 / 10 000 | yo‘q | 49 | 397 | 557 | 643 |
| 1 000 / 10 000 / 100 000 | yo‘q | 50 | 390 | 548 | 644 |
| 10 000 / 100 000 / 1 000 000 | yo‘q | 44 | 422 | 714 | 1075 |
| 10 000 / 100 000 / 1 000 000 | **20 ta** | **111** | **157** | **328** | **645** |
| Shu hajm, 50 foydalanuvchi | 20 ta | 103 | 455 | 729 | 1315 |

Sabab: har amal PostgreSQL’ga yangi ulanish ochardi. Endi API 20 tagacha ulanishni ochiq saqlaydi (`POSTGRES_POOL`). Har berilishda tashkilot qayta o‘rnatiladi, qaytganda hammasi tozalanadi (`test_rc_live.Pool`).

**Syslog (UDP, bitta manba, chegara 5000/s ga ko‘tarilgan):** 1000, 3000 va 4800 xabar/s yuborildi, jami 150 000 ta, hammasi saqlandi, yo‘qolgani 0. Qabul qiluvchi 55 MB xotira oldi. Generator bundan tez yubormadi, yuqori chegara topilmagan. Standart chegarada (50/s) 5000 tadan 747 tasi saqlandi, 4253 tasi rad etilgani hisobda ko‘rindi.

**PENDING:** 24–72 soatlik ishlash, disk I/O, AI kechikishi, 50 dan ortiq foydalanuvchi, alohida serverdagi baza.

## Navigatsiya (90 ta o‘tish)

| | Oldin | Hozir |
|---|---|---|
| Mediana / P95 | 546 / 790 ms | 48 / 70 ms |
| Menyu qayta yaratilishi | 90/90 | 0/90 |
| Shellsiz kadrlar | 2803 | 0 |
| CLS | 0.033 | 0 |

## Katta hajm: 10 000 qurilma, 610 000 tekshiruv, 100 000 hodisa, 1500 topilma

2 yadroli muhit, 5 urinish medianasi:

| Sahifa | ms | Sahifa | ms |
|---|---|---|---|
| Pasportlar | 368 | Bitta pasport | 65 |
| Qamrov | 388 | Ballar | 269 |
| Digital Twin | 261 | Purple | 342 |
| Tergov | 74 | Replay (1 kun) | 239 |
| Tavsiyalar | 894 | Odatiy holat | 607 |
| Haftalik hisobot | 1159 | Blue Team dashboardi | 477 |

**20 foydalanuvchi, 60 ta og‘ir so‘rov (pasportlar, qamrov, tergov):**

| Hajm | Oldin: mediana / eng uzuni | Hozir |
|---|---|---|
| 100 ming hodisa | 4439 / 7854 ms | 333 / 639 ms |
| 1 mln hodisa, 1 mln log | xatolar bilan (503) | 942 / 2104 ms, xatosiz |

Nima o‘zgardi: natija 20 soniya umumiy (`cache.py`, bitta hisob, qolganlar kutadi), o‘zgarishdan keyin darhol yangilanadi; ikkita indeks (`042_scale.sql`); PostgreSQL JIT o‘chirildi; dashboard signallari parallel. Kesh tashkilot, filial va huquq bo‘yicha alohida.

| 1 mln hodisa, ms | Birinchi ochilish | Keyingi 20 s |
|---|---|---|
| Pasportlar / bitta pasport | 502 / 20 | 14 / 19 |
| Qamrov / ballar | 683 / 396 | 11 / 13 |
| Purple / tavsiyalar | 815 / 1013 | 11 / 10 |
| Tergov / replay (1 kun) | 139 / 299 | 139 / 285 |
| Blue Team dashboardi | 1268 | 18 |
| Haftalik hisobot | 1467 | 1499 |

Sinov dastur ichida (TestClient) o‘tkazildi, tarmoq va brauzer vaqti kirmaydi.

## 2026-12-26: haqiqiy HTTP orqali P50/P95/P99

Muhit: 2 yadro, 8 GB. PostgreSQL, Redis, API va yuklama generatori bitta mashinada. 10 000 qurilma, 105 000 hodisa, 18 000 alert guruhi, 6 000 tergov, 200 rack. Buyruq: `scripts/bench_http.py`. 15 manzil, xato javob 0.

| | So‘rov | P50 | P95 | P99 |
|---|---|---|---|---|
| 1 foydalanuvchi, 2 worker (sovuq kesh bilan) | 300 | 60 ms | 182 ms | 458 ms |
| 20 foydalanuvchi, 2 worker | 3000 | 377 ms | 813 ms | 1080 ms |
| 1 foydalanuvchi, 1 worker | 300 | 14 ms | 110 ms | 160 ms |
| 20 foydalanuvchi, 1 worker | 3000 | 347 ms | 711 ms | 1002 ms |

20 foydalanuvchi tanaffussiz so‘raydi, bu odatdagi ishdan og‘irroq. Ikkinchi worker tezlik bermadi: mashinada bo‘sh yadro yo‘q edi. Eng sekini: tavsiyalar va Digital Twin, P99 2,7–2,8 s. API xotirasi: 1 worker bilan 261 MB.

**Guruhlash (`autopilot.correlate`)**, 75 000 mos hodisa, 10 000 qurilmaga tasodifiy tarqalgan:

| | Oldin | Hozir |
|---|---|---|
| Birinchi to‘liq ishlov | 500 s da tugamadi, natija saqlanmadi | 142 s, 4 bo‘lakda, har bo‘lak saqlanadi |
| Yangi 1000 hodisa (5 o‘lchov) | — | 3,1–3,5 s |
| 200 ochiq ishni yangilash | — | 0,5 s |

O‘lchov bir ishga tushirishda 20 soniyalik chegara bilan olingan, hozir chegara 10 soniya: bo‘laklar soni ko‘payadi, umumiy vaqt qayta o‘lchanmagan.

**Sahifalar orasida o‘tish** (brauzer, 20 o‘tish): mediana 85 ms, P95 180 ms. GitHub serverida 199 va 1208 ms. Oq kadr 0, menyu qayta yaratilishi 0, bir soniya ichida takroriy so‘rov 0 (9 sahifa, 2 o‘lcham).

**Yengil profil** `compose.light.yaml` tuzilishi tekshirildi, 4 GB serverda o‘lchanmagan.

**QA P1 tuzatishlaridan keyin** (xuddi shu baza va buyruq, 2 worker, 20 foydalanuvchi, 3000 so‘rov): P50 386, P95 896, P99 1460 ms, xato 0. Avval 377, 813, 1080 edi. Alert guruhlari ro‘yxati P50 693 → 760 ms: filial va kelib chiqish tekshiruvi qo‘shildi. Bir martalik o‘lchov, farqning bir qismi tasodifiy bo‘lishi mumkin.
