# To‘rtta mustaqil yo‘nalish

Kirgandan keyin `/uz` da yo‘nalish tanlanadi: System Monitoring, Blue Team, Red Team, AI Center. Foydalanuvchi faqat ruxsat berilgan yo‘nalishlarni ko‘radi.

## Qaysi yo‘nalishda ekanimiz qanday aniqlanadi

`apps/web/app/workspaces.ts`, `workspaceOf()`:

1. Manzildagi `?ws=`. Umumiy sahifalar (dashboards, discover, assets, reports, settings, connections) shu belgi bilan ochiladi, shuning uchun havola hamkasbda ham o‘sha yo‘nalishda ochiladi.
2. Sahifa faqat bitta yo‘nalishga tegishli bo‘lsa, o‘sha.
3. Aks holda oxirgi yo‘nalish (`nazar_ws` cookie, maxfiy emas).

Shell sahifalar orasida qayta yaratilmaydi. Yo‘nalish render paytida aniqlanadi, shuning uchun bitta kadrda ham boshqa menyu ko‘rinmaydi.

## Har bir yo‘nalishda alohida

| Nima | Qayerda |
|---|---|
| Menyu | `menus` (asosiy bandlar va yig‘iladigan guruhlar) |
| Bosh dashboard | `tpl:system-main`, `tpl:blue-main`, `tpl:red-main`, `tpl:ai-main` |
| Dashboard kutubxonasi va builder | `custom_dashboards.workspace`, `GET /dashboards?workspace=`, `GET /dashboards/catalog?workspace=` |
| Qidiruv (Ctrl+K) | menyu, `/discover/universal?workspace=`; AI Center’da qurilma qidirilmaydi |
| Tavsiyalar va qo‘ng‘iroqcha | `GET /dashboards/attention?workspace=` (System’da qurilma alertlari) |
| Hisobot | `/reports?ws=` |
| Davr, filtr, oxirgi dashboard, menyu holati, sevimlilar, so‘nggi sahifalar | `localStorage`, kalit: tur + login + yo‘nalish |

## Huquq

Menyuni yashirish faqat qulaylik. Rad etish API’da: `memberships.workspaces` bo‘yicha `permissions.within_workspaces()` yopiq yo‘nalish modullarini rol matritsasidan olib tashlaydi, so‘rov 403 oladi. Umumiy modullar (assets, dashboards, discover) rolga bog‘liq qoladi. `NULL` = rol ruxsat bergan hamma yo‘nalish.

Migratsiya 040 eski dashboardlarni bir marta, ma’lumotiga qarab joylashtiradi: hodisa va insident → Blue, zaiflik → Red, qolgani → System.
