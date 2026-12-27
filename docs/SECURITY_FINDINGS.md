# Xavfsizlik topilmalari (RC1, 2026-12-27)

Tekshiruv sintetik ma’lumot bilan, izolyatsiyalangan muhitda o‘tdi. Mustaqil pentest emas. Testlar: S = `tests/test_rc_security.py`, L = `tests/test_rc_live.py` (haqiqiy PostgreSQL va Redis), Z = `tests/test_webscan_real.py` (haqiqiy OWASP ZAP 2.16.1), B = `apps/web/scripts/body.test.mjs`.

| # | Daraja | Topilma va ta’siri | Tuzatish | Test |
|---|---|---|---|---|
| F-01 | High | 18 ta router `BoundedBodyRoute` siz edi. So‘rov tanasi sessiyadan oldin o‘qiladi, ya’ni kirmagan odam ham API xotirasini to‘ldira olardi | Barchasiga chegara. Yangi route chegarasiz qo‘shilsa, test yiqiladi | S `BodyLimits` |
| F-02 | High | Web ko‘prigi (`api/nz`, `collector-agent`, `ingest`) tanani to‘liq o‘qib, keyin o‘lchardi. `Content-Length` siz oqim chegaralanmasdi | `app/body.ts`: bo‘laklab o‘qiydi va chegarada to‘xtaydi. Caddy’da 12 MB chegara bor edi | B |
| F-03 | High | Veb tekshiruvda nom bir marta tekshirilardi, ZAP uni keyin o‘zi qayta aniqlardi (DNS rebinding). ZAP tarmog‘i ochiq edi | `egress.py`: ZAP faqat shu proksi orqali chiqadi, manzil boshida qotiriladi, boshqa host va port 403. Compose’da ZAP ichki tarmoqda | S `Egress`, Z |
| F-04 | High | Ruxsatnoma tekshiruv ketayotganda bekor qilinsa, crawl davom etardi | Har 3 soniyada qayta so‘raladi. Tugasa yoki baza javob bermasa, avval chiqish yopiladi, holat `stopped` | L `WebChecks`, Z |
| F-05 | Medium | Doiradagi nom chiqarib tashlangan (`excluded`) manzilga olib borsa, ruxsat berilardi | Aniqlangan har manzil istisnolar bilan solishtiriladi | L |
| F-06 | High | RLS: tashkiloti hali noma’lum so‘rov barcha tashkilotlarni ko‘rardi (`*`) | Endi hech narsa ko‘rmaydi. Kirish, platforma operatori va token qidiruvi `connect_everyone()` ni ochiq so‘raydi, modullar ro‘yxati testda qotirilgan | S `RowSecurity`, L `Walls` |
| F-07 | High | Parolni bilgan odam administratorning MFA’sini egasidan oldin o‘z telefoniga ulay olardi | Birinchi ulash uchun 72 soatlik kod kerak. Uni server yoki **boshqa** administrator beradi, bazada faqat hash | L `Enrollment`, `hardening-browser.mjs` |
| F-08 | High | AI Firewall siyosati faqat qo‘lda tekshirish formasida ishlardi. Assistent, bilimlar bazasi, brief, fayl tahlili va reja undan chetda edi | `ai_firewall.py` har `chat` va `embed` chaqiruvi oldida. Rad etilsa, qoidalar asosidagi javob ko‘rsatiladi | S `Firewall`, L |
| F-09 | Medium | Faoliyat jurnali fayli izsiz o‘zgartirilishi mumkin edi | Har yozuv oldingisining hash’ini saqlaydi, zanjir holati bazaga faqat qo‘shib yoziladi. `GET /activity/integrity` o‘zgargan, o‘chirilgan va oxiri kesilgan yozuvni topadi | S `ActivityChain`, L |
| F-10 | Medium | Xabar matniga tushgan parol, token, karta raqami jurnalda ochiq qolardi | Yozishdan oldin maskalanadi | S |
| F-11 | Low | `http://host:99999/` 500 xato berardi | `invalid_port`, 422 | S `WebAddresses` |
| F-12 | Medium | PostgreSQL image’ida `gosu` eskirgan Go bilan yig‘ilgan (CVE-2025-68121, Critical deb belgilangan). Nazar bu TLS kodini ishlatmaydi, shuning uchun Medium | `su-exec` bilan almashtirildi. CI endi tayyor image’larni ham skanerlaydi | CI `compose` |
| F-13 | Medium | UPS drayveri hali javob olmagan paytda “batareyada emas, nosozlik yo‘q” ko‘rinardi | `WAIT` yoki quvvat holati yo‘q bo‘lsa, qiymat noma’lum | `test_adapters.NutStatus` |

## Skanerlar

| Vosita | Natija |
|---|---|
| Bandit (medium+) | 103 ta B608: qo‘lda ko‘rildi, so‘rovga faqat koddagi va Pydantic maydonlaridagi nomlar qo‘yiladi, qiymatlar parametr. XML o‘qiladigan 5 joyda DOCTYPE/ENTITY rad etiladi. Yangi zaiflik topilmadi |
| Gitleaks (RC tarixi, 226 commit) | 3 ta signal, uchalasi yolg‘on: test namunalari va o‘zgaruvchi nomi |
| npm audit | 0 |
| pip-audit | 1: `pillow` CVE-2026-137940, tuzatilgan versiyasi yo‘q. Nazar `ImageMath` ni ishlatmaydi |
| Trivy (CI) | Kod, sirlar va image’lar: `QA_TEST_RESULTS.md` |

| OWASP ZAP, Nazar’ning o‘ziga passiv | Kirmagan holda 159 ta, administrator bilan 427 ta manzil. High yo‘q |

ZAP’ning Medium signallari: `style-src 'unsafe-inline'` (diagrammalar uchun ataylab qoldirilgan, skriptlar nonce bilan himoyalangan) va formada anti-CSRF token yo‘qligi (o‘rnida Origin tekshiruvi va SameSite cookie ishlaydi). “Private IP” signallari sintetik qurilma manzillari. Faol skanerlash o‘tkazilmadi.

Semgrep ishlamadi: qoidalar serveri (`semgrep.dev`) bu muhitdan yopiq (**BLOCKED**).

## Qolgan xavflar

`REMAINING_ISSUES.md`.
