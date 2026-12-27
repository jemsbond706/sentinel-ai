# Test natijalari (RC1, 2026-12-27)

Commit `46edc35`, GitHub Actions: barcha 10 ta ish muvaffaqiyatli. Undan keyingi commit’lar natijasi PR #89 da.

| Tekshiruv | Natija | Qayerda |
|---|---|---|
| Ruff lint va format | O‘tdi | CI `api` |
| Backend unit | 865 ta: 634 o‘tdi, 231 tasi shu qadamda atay o‘tkazib yuboriladi (keyingi qatorlarda alohida ishlaydi) | CI `api` |
| Live: haqiqiy PostgreSQL, Redis, OpenLDAP, snmpd, upsd | **217/217**, skip 0 | CI `api` |
| AI Gateway | 13/13 | CI `api` |
| Frontend lint, typecheck, build | O‘tdi | CI `web` |
| Frontend unit | 134/134 | CI `web` |
| Monitoring brauzer testlari | 73/73, skip 0 | CI `web` |
| Compose: API smoke, RBAC, IDOR, brauzer, 320–3840 px | 117/117, skip 0 | CI `compose` |
| Shifrlangan zaxira, tiklash mashqi va bazani almashtirish | O‘tdi: 12 hisob, 3 tashkilot, 19 qurilma, 41 insident | CI `compose` |
| HTTPS, HSTS, majburiy MFA, ulash kodi | O‘tdi | CI `compose` |
| Haqiqiy OWASP ZAP 2.16.1, chiqish darvozasi orqali | 2/2 | CI `webscan` |
| Haqiqiy tashqi bazalar va monitoring serverlari | O‘tdi (3 guruh) | CI `servers` |
| Haqiqiy lokal modellar qwen3:4b va qwen2.5:7b | 3/3 har birida | CI `model` |
| Trivy: kod, sirlar, image’lar | O‘tdi (`gosu` almashtirilgach) | CI |

Avvalgi ekspertizada bajarilmagan 201 ta live test shu 217 taning ichida.

## Yo‘lda topilgan xatolar

| Muammo | Sababi | Yechim |
|---|---|---|
| Izolyatsiya testida 401 | Test sessiyasi 10 daqiqa, sekin mashinada to‘plam uzoqroq | Sessiya 1 soat, assertion’lar o‘zgarmadi |
| NUT testi beqaror | Mahsulotdagi haqiqiy xato (F-13) | Kod tuzatildi, test yozildi |
| `compose` yiqildi | `gosu` dagi CVE | Dockerfile tuzatildi |

## Uzilishlar (lokal, haqiqiy xizmatlar)

| Holat | Natija |
|---|---|
| PostgreSQL to‘xtadi | 503, 0,26 s ichida; `/health` ishlaydi. Qaytgach birinchi so‘rov 200 |
| Redis to‘xtadi | 503. Bo‘sh qaytsa, sessiyalar tugaydi (401), qayta kirish kerak |

## Rollar

25 ta rolning har biri har ro‘yxat manzilida o‘z matritsasiga mos javob oladi (`test_every_role_gets_exactly_its_matrix_on_every_list`). Boshqa tashkilot, yopiq yo‘nalish va boshqa filial ham barcha route’larda tekshiriladi (`test_isolation_live.py`).
