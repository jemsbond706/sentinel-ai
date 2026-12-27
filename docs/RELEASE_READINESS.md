# Release tayyorligi (RC1, 2026-12-27)

**Xulosa: sinov (pilot) o‘rnatish uchun tayyor. Production uchun hali emas**: mustaqil pentest, haqiqiy qurilmalar, uzoq ishlash sinovi va egasining tasdig‘i yo‘q.

| Talab | Holat | Dalil |
|---|---|---|
| Ma’lum P0 kamchiliklar yopilgan | VERIFIED | `SECURITY_FINDINGS.md`: P0 topilmadi |
| P1 yopilgan yoki egasiga berilgan | IMPLEMENTED | `REMAINING_ISSUES.md` |
| Yagona RC branch | VERIFIED | `EXPERT_REVIEW.md` |
| To‘rtta mustaqil yo‘nalish | VERIFIED | `workspaces-browser.mjs`, `test_a_closed_workspace_is_closed_on_every_route` |
| Majburiy CI | VERIFIED | `QA_TEST_RESULTS.md` |
| Tashkilot va foydalanuvchi huquqlari | REAL TESTED | `test_isolation_live.py`, `test_rc_live.Walls` |
| O‘rnatish | REAL TESTED | CI `compose`, Linux |
| Yangilash | IN PROGRESS | `.env` ni to‘ldirish sinalgan, eski versiyadan to‘liq yangilash yo‘q |
| Rollback | NOT STARTED | Tayyor yo‘l: zaxiradan tiklash |
| Zaxira va tiklash | REAL TESTED | CI `compose` |
| Yuklama: 10 000 qurilma, 1 mln log | REAL TESTED | `PERFORMANCE_REPORT.md` |
| 24–72 soat | NOT STARTED | — |
| Bitta serverdan ortiq HA | NOT STARTED | Bitta serverda HA **yo‘q** |
| Data Center protokollari | MOCK TESTED | Haqiqiy `snmpd` va `upsd`, sintetik qiymat. UPS va konditsionerda emas |
| Tarmoq qurilmalari (FortiGate, Cisco va boshqalar) | BLOCKED | Qurilma yo‘q |
| Mustaqil pentest | NOT STARTED | — |

## RPO va RTO

Zaxira har kecha olinadi, shuning uchun RPO 24 soatgacha. Kamroq kerak bo‘lsa, WAL arxivlash kerak (yo‘q). Katta bazada RTO o‘lchanmagan.

## Ko‘p serverli HA rejasi

1. PostgreSQL: asosiy va sinxron nusxa (Patroni yoki boshqariladigan xizmat), WAL arxivi alohida joyda.
2. Redis: Sentinel, 3 ta tugun.
3. API va web: 2 tadan nusxa, oldida balanslagich. Sessiyalar Redis’da, lekin faoliyat jurnali lokal faylda: avval umumiy joyga yoki bazaga ko‘chirish kerak.
4. Syslog: ikkita qabul qiluvchi, umumiy manzil (VRRP).
5. Sinov: har tugunni yuklama ostida o‘chirish, yo‘qolgan xabar va tiklanish vaqtini o‘lchash.

## Merge tartibi

1. Lokal kompyuterdagi yuborilmagan ishni tekshirish.
2. PR #89 ni ko‘rish, `main` himoyasini yoqish.
3. Production nusxasini olish, sinov serverida yangilab ko‘rish.
4. Administratorlarga MFA ulash kodini tayyorlash.
5. Egasining tasdig‘i bilan merge.
