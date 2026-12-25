# Tezlik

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
