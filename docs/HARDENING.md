# Tanqidiy tekshiruvdan keyingi himoya (2026-12-26)

Har bir topilma, nima qilingani va qaysi test ushlab turishi. Testlar: `apps/api/tests/test_hardening_live.py` (H), `apps/api/tests/test_origin_live.py` (O), `apps/web/scripts/hardening-browser.mjs` (B), CI’dagi “The installation as delivered” qadami (C).

| Topilma | Endi | Test |
|---|---|---|
| Hamma xizmat bitta superuser hisobida | 7 ta xizmat hisobi va faqat o‘qiydigan zaxira hisobi. Egasi faqat `migrate` xizmatida. Tashqi tarmoqqa chiqadigan xizmatlar faqat o‘z jadvallarini ko‘radi | H `Accounts`, C |
| Bazada tashkilotlar devori yo‘q | `org_id` bor har jadvalda row-level security. A’zo so‘rovida baza faqat uning tashkilotini ko‘rsatadi | H `test_a_query_that_forgets…`, `test_every_page_of_a_member…` |
| Redis parolsiz | 3 ta hisob. Sessiya kalitlariga faqat API tegadi | C |
| Begona odam kirishni to‘sib qo‘yadi | Avval kirgan brauzerning urinishlari alohida sanaladi. Begonalar uchun chegaralar bo‘shatilmadi, bitta manzil uchun yangi chegara qo‘shildi | H `SignIn`, B |
| MFA majburiy emas | Administrator va operator uni yoqmaguncha boshqa sahifa ochilmaydi (`MFA_REQUIRED`) | H, B |
| Faoliyat jurnalini o‘chirish mumkin | Tozalash yozuvlarni arxivga oladi (`GET /activity?archived=true`). Audit jadvallariga API faqat qo‘sha oladi | H, `test_activity` |
| Kirish manzili yozilmaydi | Har kirish yozuvida manzil va brauzer tanishligi | H |
| Soxta syslog | Manbaga “TCP” yoki “faqat TLS” talab qo‘yiladi. TLS’da qurilma sertifikati tekshiriladi | H `Channel` |
| Barcha manzillar ro‘yxati ochiq | `/openapi.json` va `/docs` yopiq (`API_DOCS`) | H, C |
| Zaxira nusxa yo‘q | Har kecha shifrlangan nusxa, yozilgach to‘liq qayta o‘qiladi. Tiklash va mashq skripti | C |
| Yangilash skripti ishlamaydi | Yangi manzil qabul qilinadi, yetishmagan sirlar qo‘shiladi | qo‘lda |
| HTTPS yo‘q | `https` xizmati (Caddy) | C |
| Ogohlantirish faqat Telegramda | Email kanal. Telegramga data-markaz signallari qo‘shildi | H `Notices` |
| Syslog 30 kun / 500 ming | 90 kun / 1 million. Chegaraga yetilsa, sahifada yoziladi | H |
| LDAP/SSO yo‘q | Parolni LDAP yoki Active Directory tekshiradi. Huquqlar Nazarda qoladi | H `Directory` (haqiqiy OpenLDAP) |
| Demo qurilmalar real hisobga qo‘shiladi | Dashboard, ustuvorlik va ballarda hisoblanmaydi | O |

## Har qanday ekran

`app/fit.css` va `scripts/fit-browser.mjs`: har sahifa 320 dan 3840 pikselgacha 8 xil ekranda o‘lchanadi. Yon tomonga chiqib ketish ham, chetdagi bo‘sh joy ham testni yiqitadi. Full HD’dan katta ekranda yozuv ham kattalashadi.

## O‘rnatish va yangilash

```sh
bash scripts/init-env.sh                              # .env dagi yetishmagan sirlar; borlari o‘zgarmaydi
bash scripts/init-env.sh --https nazar.example.uz     # kompaniya tarmog‘i uchun HTTPS
docker compose --env-file .env -f infra/docker/compose.yaml up --build --wait
```

`.env` nusxasini serverdan va zaxira nusxalardan **boshqa joyda** saqlang. `BACKUP_KEY` va `NAZAR_SECRET_KEY` yo‘qolsa, nusxani ochib bo‘lmaydi.

Avvalgi o‘rnatishda birinchi yangilanishdan keyin administratorlar kirganda MFA sahifasi ochiladi. Telefon yo‘qolsa: `docker compose … exec migrate python -m sentinel_api.accounts reset-mfa <nom>`.

HTTPS sertifikatini Caddy o‘zi imzolaydi, shuning uchun brauzer ogohlantiradi. O‘z sertifikatingizni `data/certs` ga qo‘yib, `.env` da `NAZAR_TLS=/certs/nazar.crt /certs/nazar.key` deb yozing.

**Administratorning birinchi kirishi.** MFA’ni yoqish uchun paroldan tashqari kod kerak (72 soat, bir marta ko‘rsatiladi):

```sh
docker compose … exec migrate python -m sentinel_api.accounts enrollment-code <nom>
```

Yoki boshqa administrator: Foydalanuvchilar va ruxsatlar → MFA kodi. Kodni paroldan alohida yetkazing.

## Zaxira va tiklash

```sh
docker compose … exec backup sh /usr/local/bin/nazar-backup now     # hoziroq
bash scripts/restore.sh --check                                     # mashq: vaqtinchalik bazaga tiklab ko‘radi
bash scripts/restore.sh --replace <fayl>                            # bazani almashtiradi, oldin yangi nusxa oladi
```

`BACKUP_DIR` ni boshqa disk yoki tarmoq papkasiga yo‘naltiring. Aks holda disk buzilsa, nusxa ham yo‘qoladi.

## Email, katalog, syslog TLS

- **Email:** `SMTP_HOST`, `SMTP_FROM`, kerak bo‘lsa `SMTP_USER`, `SMTP_PASSWORD`. `COMPOSE_PROFILES` ga `mail` qo‘shiladi. Qabul qiluvchilar: Sozlamalar → Email orqali ogohlantirish.
- **LDAP/AD:** `LDAP_URL=ldaps://dc1.example.uz`, `LDAP_USER={username}@example.uz`, ichki CA bo‘lsa `LDAP_CA_FILE=/certs/ca.crt`. So‘ng foydalanuvchi formasida “Kompaniya katalogi” tanlanadi.
- **Syslog TLS:** `SYSLOG_TLS_CERT`, `SYSLOG_TLS_KEY`, `SYSLOG_TLS_CA` (`/certs/...`), port 6514.

## Tashqaridan kuzatish

`scripts/watch-nazar.sh` boshqa kompyuterda har daqiqa ishga tushiriladi va Nazar javob bermasa xabar beradi.

## Hali ham ochiq

- **Bitta server.** Server to‘xtasa, monitoring ham to‘xtaydi. Buni kod emas, ikkinchi server hal qiladi.
- **RLS chegarasi.** Kirish, platforma operatori va qurilma tokeni bo‘yicha qidiruv barcha tashkilotlarni ko‘radi (`connect_everyone`), qolgan so‘rovlar tashkilot aniqlanguncha hech narsa ko‘rmaydi. Ixtiyoriy SQL bajara olgan hujumchi `nazar.org` ni o‘zi o‘zgartira oladi: RLS xato so‘rovdan himoya qiladi, buzilgan API’dan emas.
- **Yangi brauzer.** Hujum paytida avval kirmagan brauzer kutib turadi.
- SSO (SAML/OIDC) yo‘q. Images digest bilan qotirilmagan. Mustaqil pentest o‘tkazilmagan.
- Repo egasi qiladigan ishlar: litsenziya tanlash, `main` ni himoyalash, PR’larni ko‘rib qo‘shish.
