# Xavfsizlik pasporti

Har bir qurilma uchun 20 bo‘lim: umumiy, texnik, tarmoq, mas’ul, muhimlik, OT, firmware, monitoring, himoya, log, zaxira, o‘zgarishlar, topilmalar, incidentlar, uzilishlar, bog‘liqliklar, muvofiqlik, xizmat ko‘rsatish, risk, tavsiyalar. PDF, Word va JSON eksporti bor.

## Risk bali (0 past, 100 yuqori)

| Qism | Vazn | Qiymati |
|---|---|---|
| Ochiq topilmalar | 35 | Eng jiddiysi (kritik 1, yuqori 0.7, o‘rta 0.35, past 0.1), har biri uchun +0.03, ko‘pi bilan +0.15 |
| Faol incidentlar | 15 | Har biri 0.6, ko‘pi bilan 1 |
| 7 kunlik jiddiy hujumlar | 15 | Soni / 50 |
| Monitoring | 15 | Yo‘q 1, eskirgan 0.8, javob bermaydi 0.7 |
| Log | 10 | Yo‘q 1, eskirgan 0.7 |
| Zaxira | 10 | Muvaffaqiyatsiz 1 |

Ball = ma’lum qismlar yig‘indisi / ma’lum vazn. Noma’lum qism hisobdan chiqadi. Ma’lum vazn 60 dan kam bo‘lsa, ball **berilmaydi**. Tekshirilmagan qurilmada “topilma yo‘q” dalil hisoblanmaydi.

## Identifikatsiya

Seriya raqami, MAC, agent ID va virtual muhit ID kuchli belgi, IP va nom kuchsiz. Integratsiya kuchli belgi bo‘yicha mavjud qurilmani topadi. IP mos, lekin seriya raqami boshqa bo‘lsa, yozuv rad etiladi. Bazadagi takroriy yozuvlarni faqat odam tasdiqlaydi. Hech narsa o‘chirilmaydi.

Versiya faqat tavsif o‘zgarganda ortadi, o‘lchovlar versiya yaratmaydi.
