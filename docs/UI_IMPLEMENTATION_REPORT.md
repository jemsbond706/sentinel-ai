# Interfeys hisoboti

Asos: egasi tasdiqlagan 5 ta rasm (tanlash sahifasi va 4 ta dashboard) va 7-topshiriq matni. Rasmdagi raqamlar kodga yozilmagan.

| Rasmdagi element | Holat |
|---|---|
| To‘liq kenglikdagi header, ko‘k ko‘z, NAZAR, qidiruv, initsiallar, ism, rol | Bajarildi |
| “← Yo‘nalishlarga qaytish”, yo‘nalish nomi o‘z rangida, to‘ldirilgan faol band | Bajarildi |
| 5 KPI (rangli ikonka, qiymat, mini ustunlar) | Bajarildi. Mini ustunlar faqat haqiqiy tarixi bor ko‘rsatkichda chiqadi |
| 2 + 2 vizualizatsiya, to‘liq kenglikdagi jadval, “Jami”, sahifalash | Bajarildi |
| Filial, davr, + Panel | Bajarildi. Yoniga filtr, avtoyangilash, to‘liq ekran, kutubxona qo‘shilgan |
| DEMO belgisi | Faqat tashkilotda simulyatsiya qilingan qurilma bo‘lsa chiqadi |
| 4 ta karta va chizmalar | Bajarildi (`illustrations.tsx`, SVG, o‘zimiz chizganmiz) |

## Rasmdan farqlar

- “Auditlar bajarilishi” server guruhi emas, audit turi bo‘yicha: bazada audit uchun server guruhi maydoni yo‘q.
- Ustuvorlik 0–1 emas, 0–100 ball: tarkibi “Nega?” ostida ochiladi. Hisob qoidalar asosida, AI modeli ishtirok etmaydi.
- Blue Team alertlarida “Tahlilda” o‘rniga “Faol/Tinch” (oxirgi bir soatda takrorlanganmi): alertning o‘zida ko‘rib chiqish holati saqlanmaydi, u insidentda.
- Rasmda yo‘q bandlar yo‘qolmagan, menyu ostidagi yig‘iladigan guruhlarda turibdi.
- Shrift: Inter va JetBrains Mono (serverning o‘zidan beriladi).
