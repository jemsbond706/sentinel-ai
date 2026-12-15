# Sentinel AI

Sentinel AI infratuzilma monitoringi uchun mahalliy ishlaydigan platforma. Sprint 1 tarkibiga FastAPI, Next.js, PostgreSQL va Redis kiradi. Dashboard o‘zbek va ingliz tillarida namuna ma’lumotlarini ko‘rsatadi.

## Mahalliy ishga tushirish

WSL2 Ubuntu’da Docker Desktop integratsiyasini yoqing. Docker Compose v2 va OpenSSL kerak. Buyruqlarni repozitoriy ildizidan bajaring.

```sh
./scripts/setup-env.sh   # .env, PostgreSQL paroli va SENTINEL_SECRET_KEY ni yaratadi
docker compose --env-file .env -f infra/docker/compose.yaml up --build --wait
```

Real qurilmalarni ulash bo‘yicha to‘liq qo‘llanma: [docs/QURILMA_ULASH.md](docs/QURILMA_ULASH.md).

| Manzil | Vazifasi |
| --- | --- |
| http://127.0.0.1:3000 | O‘zbekcha demo dashboard. Inglizcha versiya uchun `/en` ni oching. |
| http://127.0.0.1:3000/health | Web jarayoni holati |
| http://127.0.0.1:8000/health | API jarayoni holati |
| http://127.0.0.1:8000/health/ready | PostgreSQL va Redis tayyorligi. Bog‘liqlik ishlamasa, HTTP 503 qaytadi. |
| http://127.0.0.1:8000/docs | OpenAPI interfeysi |

PostgreSQL va Redis faqat API bilan bo‘lishilgan ichki Compose tarmog‘ida ishlaydi. API va web portlari faqat loopback manzilida ochiladi. Portlar band bo‘lsa, `.env` ichida `API_PORT` va `WEB_PORT` qiymatlarini o‘zgartiring.

```sh
docker compose --env-file .env -f infra/docker/compose.yaml down
```

Bu buyruq PostgreSQL va Redis ma’lumotlarini Docker volume’larida saqlaydi. PostgreSQL paroli volume birinchi marta ishga tushganda o‘rnatiladi. API konteyneri ishga tushganda `apps/api/sentinel_api/migrations/001_accounts.sql` migratsiyasini qo‘llaydi. Migratsiya mavjud hisoblarni saqlagan holda qayta bajarilishi mumkin.

## Mahalliy hisob

Dashboard demo rejimida ochiq. Kirish va chiqishni sinash uchun stek ishga tushgach, mahalliy sinov hisobini yarating.

```sh
docker compose --env-file .env -f infra/docker/compose.yaml exec api python -m sentinel_api.accounts create-user demo-user
```

So‘rov chiqqanda kamida 12 belgili sinov parolini kiriting. Dashboard tepasidagi **Kirish** tugmasidan foydalaning. API mijozlari uchun `POST /auth/login` bearer token beradi, `GET /auth/me` joriy hisobni qaytaradi va `POST /auth/logout` sessiyani bekor qiladi.

Parol PostgreSQL’da tasodifiy salt bilan scrypt xeshi sifatida saqlanadi. Redis sessiya tokenining SHA-256 xeshini 8 soat saqlaydi va foydalanuvchi nomi va butun stek bo‘yicha kirish urinishlarini cheklaydi. API bir vaqtda ko‘pi bilan to‘rtta parol xeshini hisoblaydi. Brauzer sessiya tokenini HttpOnly, SameSite=Lax cookie orqali uzatadi. HTTPS orqali cookie avtomatik Secure bo‘ladi. HTTP orqali kirish faqat loopback manzillarida ishlaydi. HTTPS ortida reverse proxy ishlatilsa, brauzer yuborgan Host saqlanishi kerak. `SESSION_COOKIE_SECURE=true` HTTP orqali kirishni loopbackda ham o‘chiradi.

Sprint 1 autentifikatsiyasi mahalliy hisoblar uchun. Tashkilot a’zoligi, RBAC, audit, MFA va parolni tiklash keyingi bosqichda.

## Tekshiruvlar

Docker steki ishlayotganida Node.js 24 bilan smoke testni bajaring. Portlarni o‘zgartirgan bo‘lsangiz, `API_URL` va `WEB_URL` orqali tegishli manzillarni bering. CI ikkita vaqtinchalik sinov hisobini yaratib, kirish, joriy hisob, urinishlar limiti va sessiyani bekor qilishni ham tekshiradi.

```sh
npm --prefix apps/web run test:smoke
```

Chromium o‘rnatilgan bo‘lsa, ekran o‘lchamlari va til almashtirishni brauzerda tekshiring. CI shu test bilan kirish va chiqishni ham sinaydi.

```sh
npm --prefix apps/web ci
BROWSER_BIN=/usr/bin/chromium npm --prefix apps/web run test:browser
```

Docker’dan tashqarida Python 3.12 va Node.js 24 bilan lint, unit test va build ishlaydi.

```sh
python3.12 -m venv .venv
. .venv/bin/activate
python -m pip install pip==26.3
python -m pip install -r apps/api/requirements-dev.txt
ruff check apps/api services/ai-gateway
ruff format --check apps/api services/ai-gateway
(cd apps/api && python -m unittest discover -s tests -v)
(cd services/ai-gateway && python -m unittest discover -s tests -v)
npm --prefix apps/web ci
npm --prefix apps/web run lint
npm --prefix apps/web run test:unit
npm --prefix apps/web run build
```

`services/ai-gateway` tarkibida oflayn mock va kelajakdagi Ollama hamda tashqi API adapterlari uchun interfeyslar bor. Bu sprintda dashboard uchun GPU yoki model serveri talab qilinmaydi.

[Loyiha rejasi](docs/MASTER_PLAN.md)

## Sprint 2. Inventar, discovery va monitoring

Stek ishga tushganda `002_inventory.sql` migratsiyasi mavjud Sprint 1 hisoblarini saqlaydi. Oldin yaratilgan sinov hisobini tashkilotga biriktiring.

```sh
docker compose --env-file .env -f infra/docker/compose.yaml exec api \
  python -m sentinel_api.accounts assign-membership lab-local demo-user admin
```

Mahalliy CLI hisobga bitta tashkilot biriktiradi. `admin` inventarni tahrirlaydi va discovery ishlatadi. `viewer` inventar, topologiya va tarixni o‘qiydi. Tashkilot API tomonidan sessiyadagi a’zolikdan olinadi. Alohida tashkilot yaratish uchun boshqa slug va boshqa sinov hisobidan foydalaning.

Kirgach, **Qurilmalar inventari** yoki **Tarmoq topologiyasi** havolasini oching. API manzillari `/assets`, `/assets/{id}/history`, `/topology`, `/discovery` va `/discovery/audit`. Inventar `q`, `kind`, `status`, `limit` va `offset` parametrlarini qabul qiladi.

Discovery sukut bo‘yicha bloklangan. Sinash uchun `.env` ichida `DISCOVERY_ALLOWED_CIDRS=192.0.2.0/24` ni belgilang va Compose stekini yangilang. Faqat RFC 5737 test diapazoni ichidagi aniq CIDR’lar qabul qilinadi. **Oldindan ko‘rish** faqat mos sintetik qurilmalar sonini auditga yozadi. **Import va namuna olish** sintetik qurilmalarni inventarga va ICMP modelining kuzatuvini tarixga yozadi. Tashkilotga 60 soniyada beshta urinish beriladi. Navbatdagi kuzatuv uchun importni qaytaring. So‘nggi javobsiz kuzatuv inventar sahifasidagi ogohlantirishda ko‘rinadi.

Collector faqat dastur ichidagi sintetik obyektlarni tekshiradi. SNMPv3 adapteri uchun interfeys mavjud. Haqiqiy ICMP/SNMP transporti, doimiy rejalashtirilgan kuzatuv va tashqi bildirishnomalar keyingi bosqichda.

## Sprint 3. Rejalashtirilgan sintetik monitoring

API ishga tushganda `003_monitoring.sql` migratsiyasi mavjud inventar va tarixni saqlab, jadval, alert va audit jadvallarini qo‘shadi. Compose ichida scheduler API bilan boshlanadi. Tashkilot uchun jadvalni admin **Monitoring** sahifasida yoqadi. Avval inventarga RFC 5737 sintetik qurilmalarini import qiling, so‘ng oraliqni 5–3600 soniya qilib belgilang. Standart oraliq 60 soniya. Tashkilot jadvali sozlanmaguncha tekshiruv ishlamaydi.

Scheduler faqat dasturdagi aniq fixture’lar bilan mos keladigan, simulyatsiya deb belgilangan qurilmalarni kuzatadi. Kechikkan ishlar ommaviy qayta bajarilmaydi. Har bir tekshiruv tarixga yoziladi. Ketma-ket javobsiz namunalar bitta ochiq alertda qoladi. Admin alertni tasdiqlashi mumkin. Javob qaytganda alert avtomatik yopiladi va auditga yoziladi. Viewer jadval, holat va auditni ko‘radi. Qurilma o‘chirilganda yoki manzili o‘zgarganda ochiq alert yopiladi va audit saqlanadi.

API manzillari `GET /monitoring`, `PUT /monitoring/schedule`, `GET /monitoring/alerts`, `GET /monitoring/alerts/{id}/events` va `POST /monitoring/alerts/{id}/acknowledge`. Qurilma tarixi `GET /assets/{id}/history` orqali olinadi. `scheduled` maydoni rejalashtirilgan namunani discovery namunasidan ajratadi.

Cloud’da mobil ko‘rish uchun [Actions](https://github.com/jemsbondd/sentinel-ai/actions/workflows/ci.yml) dagi muvaffaqiyatli run ichidan `synthetic-monitoring-mobile` artifactini yuklab oling. ZIP ichidagi o‘zbekcha va inglizcha PNG’lar internetga ulanmasdan ochiladi. Ular 320 px ekrandagi sintetik monitoringni ko‘rsatadi. Interaktiv oqimni Compose bilan mahalliy sinovda yoki GitHub’dagi brauzer testi orqali tekshiring.

Kelajakdagi opt-in collector uchun [arxitektura qarorlari](docs/COLLECTOR_DESIGN.md).

## Sprint 4. Mock collector

Compose sintetik jadvalni alohida `collector` servisida bajaradi. Servisda host porti, tashqi tarmoqqa marshrut va Linux capability’lari yo‘q. Worker ichki Docker tarmog‘ida PostgreSQL’ga ulanadi. Joriy mahalliy Compose sozlamasida API bilan bir xil DB hisobidan foydalanadi.

**Monitoring → Collector** bo‘limida admin simulyatsiyani yoqadi. Aniq import qilingan RFC 5737 qurilmalaridan ICMP yoki SNMPv3 authPriv profilini tanlang, sozlamani saqlang va kuzatuv jadvalini yoqing. Har bir tashkilot uchun 5–3600 soniyalik oraliq, oltitagacha fixture, har bir tekshiruv uchun 0,5 soniya timeout va timeoutdan keyin ko‘pi bilan bitta qayta urinish qo‘llanadi. Opt-in yoqilmagan tashkilotlar uchun Sprint 3 sintetik monitoringi ishlashda davom etadi.

`GET /collector` holat va oxirgi tekshiruv natijasini ko‘rsatadi. `PUT /collector` va `GET /collector/audit` faqat admin uchun. Auditga administrator, vaqt va allowlist o‘zgarishi yoziladi. `GET /assets/{id}/history` natijasida collector protokoli va zarur bo‘lsa xavfsiz xato kodi ko‘rinadi. Monitoring sahifasida holat, so‘nggi tekshiruv va xato o‘zbekcha hamda inglizcha chiqadi.

Mock SNMPv3 profili authPriv, SHA-256 va AES-128 uchun belgilangan. Mock fixture tarmoq transporti, DNS, shell yoki haqiqiy credential ishlatmaydi. Qurilma va kutubxona mosligini real laboratoriyada tekshirish alohida tasdiq talab qiladi. Kelajakdagi credential faqat serverdagi secret reference sifatida ishlatiladi. Qarang: [collector dizayni](docs/COLLECTOR_DESIGN.md).

## Sprint 5. Real qurilmalar: ICMP, TCP, SNMP v2c/v3 va syslog

`005_live.sql` migratsiyasi mavjud ma’lumotlarni saqlab, tarmoq ruxsatlari, SNMP profillari, collector ishlari navbati, servis heartbeat’lari va syslog jadvallarini qo‘shadi. Sintetik (Sprint 2–4) qurilmalar avvalgidek ishlaydi.

- **Qurilma ulash** sahifasi: ruxsat etilgan tarmoqlar (CIDR, eng kattasi /16, ommaviy diapazonlar standart holatda o‘chiq), shifrlangan SNMP profillari, /22 gacha discovery va bir bosishda import, har bir ishlab chiqaruvchi uchun syslog/SNMP buyruqlari.
- **Collector** (`collector` servisi): imtiyozsiz ICMP, TCP connect, SNMP GET (sysDescr, sysObjectID, sysUpTime, sysName) va ishlab chiqaruvchini aniqlash (MikroTik, Cisco, Fortinet, Palo Alto, Check Point, Juniper, Huawei, Linux va b.). Tarmoq I/O DB tranzaksiyasidan tashqarida bajariladi; har bir tekshiruvdan oldin ruxsat qayta tekshiriladi.
- **Syslog** (`syslog` servisi): UDP/TCP (octet-counting va LF framing), RFC 3164/5424, FortiGate key=value, Palo Alto CSV, Check Point Log Exporter va CEF, Cisco, MikroTik, Linux. Manba IP yoki noyob hostname orqali tashkilotga bog‘lanadi, tezlik cheklovi va saqlash muddati bor.
- **UI**: yangi dizayn (yorug‘/qorong‘i rejim, mobil), real bosh panel (KPI, servis holati, 24 soatlik log grafigi, ogohlantirishlar, ishlab chiqaruvchilar, ulanish bosqichlari), SVG topologiya (rol bo‘yicha qatlamlar, filtr, qidiruv, tafsilot paneli), Loglar va Integratsiyalar sahifalari.

API: `GET/POST/DELETE /networks`, `GET /networks/audit`, `GET/POST/DELETE /snmp-profiles`, `GET/PUT /assets/{id}/monitoring`, `POST /assets/{id}/probe`, `POST/GET /discovery/jobs`, `GET /discovery/jobs/{id}`, `POST /discovery/jobs/{id}/import`, `GET /logs`, `GET /overview`.

Yangi `.env` sozlamalari: `SENTINEL_SECRET_KEY`, `LIVE_ALLOW_PUBLIC_NETWORKS`, `LIVE_TIMEOUT_SECONDS`, `LIVE_CONCURRENCY`, `SYSLOG_BIND`, `SYSLOG_PORT`, `SYSLOG_MATCH_HOSTNAME`, `SYSLOG_RETENTION_DAYS`. Tafsilotlar va muammolarni hal qilish: [docs/QURILMA_ULASH.md](docs/QURILMA_ULASH.md).

Hali yo‘q (keyingi bosqich): Telegram/e-mail bildirishnomalari, SNMP metrikalari (CPU, interfeys trafigi), LLDP/CDP orqali haqiqiy topologiya ulanishlari, log asosidagi alert qoidalari, collector’ni boshqa tarmoqqa alohida o‘rnatish (enrollment + outbound TLS).

## Sprint 6. Xavfsizlik markazi: Blue team, Red team, AI va tahdidlar xaritasi

`006_security.sql` migratsiyasi aniqlash qoidalari, incident’lar va ularning tarixi, IOC, hujum yuzasi kamchiliklari, simulyatsiyalar, tashkilot sozlamalari va geolokatsiyalangan trafik jadvallarini qo‘shadi.

- **Tahdidlar xaritasi** (`/map`): firewall loglaridan (FortiGate, Palo Alto, Check Point, Cisco ASA, MikroTik) trafik oqimlari xarita yoki globusda jonli animatsiya bilan; eng faol manbalar va jonli lenta. Oflayn GeoIP (`./scripts/download-geoip.sh`, DB-IP Lite). Taqdimot uchun aniq belgilangan demo rejimi.
- **Blue team · SOC** (`/soc`): 9 ta aniqlash qoidasi (brute force, port skanerlash, IPS tahdidi, IOC, konfiguratsiya o‘zgarishi, kritik log va 3 ta AI anomaliya qoidasi), incident boshqaruvi, dalillar, tarix, IOC ro‘yxati, qoidalarni sozlash.
- **Red team · Hujum yuzasi** (`/attack-surface`): o‘z qurilmalaringizni faqat xavfsiz usulda tekshirish (port ochiqligi, TLS sertifikati, SSH banneri, SNMP v2c, log yo‘qligi), tuzatish tavsiyalari, aniqlashni sinash (purple team simulyatsiyalari) va MITRE ATT&CK qamrovi.
- **AI tahlil** (`/ai`): o‘rnatilgan oflayn ekspert tahlili yoki lokal Ollama LLM (faqat xususiy tarmoq), incident tushuntirishlari va holat bo‘yicha savol-javob.

API: `/security/overview`, `/incidents`, `/incidents/{id}` (GET/PATCH), `/incidents/{id}/explain`, `/detection-rules`, `/iocs`, `/exposure`, `/exposure/scan`, `/simulations`, `/security/coverage`, `/security/settings`, `/ai/status`, `/ai/ask`, `/geo/traffic`.

Batafsil: [docs/XAVFSIZLIK.md](docs/XAVFSIZLIK.md).

## Sprint 7. Claude integratsiyasi va aqlli model tanlash

Ixtiyoriy Claude (Anthropic API) provayderi: kritik/yuqori hodisalar va murakkab savollar uchun **Claude Opus 5.5**, o‘rta vazifalar uchun Sonnet 5.5, oddiy va ko‘p sonli vazifalar uchun Haiku 5.5 avtomatik tanlanadi. Admin roziligi, ma’lumotni maskalash, oylik byudjet (80% da arzonroq model, 100% da to‘xtash), sarf hisobi va Claude → Ollama → oflayn zaxira zanjiri bor. `007_claude.sql` migratsiyasi. Batafsil: [docs/CLAUDE_INTEGRATSIYA.md](docs/CLAUDE_INTEGRATSIYA.md).
