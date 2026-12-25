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

**Bir vaqtda 20 foydalanuvchi, 60 ta og‘ir so‘rov: xato yo‘q, lekin mediana 3.7 s, eng uzuni 6.9 s.** Sabab: pasport va qamrov har so‘rovda butun parkni qayta hisoblaydi. Bunday yuklama kutilsa, natijani 30–60 soniya keshlash birinchi qadam.

Sinov haqiqiy Docker muhitida emas, dastur ichida (TestClient) o‘tkazildi. Millionlab hodisa sinalmagan.
