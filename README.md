# Nazar

Nazar infratuzilma monitoringi uchun mahalliy ishlaydigan platforma. Sprint 1 tarkibiga FastAPI, Next.js, PostgreSQL va Redis kiradi. Interfeys uch tilda ishlaydi: o‘zbek, rus va ingliz.

## Mahalliy ishga tushirish

WSL2 Ubuntu’da Docker Desktop integratsiyasini yoqing. Docker Compose v2 va OpenSSL kerak. Buyruqlarni repozitoriy ildizidan bajaring.

```sh
umask 077
if [ ! -e .env ] && [ ! -L .env ]; then
  generated_password=$(openssl rand -hex 24) &&
    sed "s/^POSTGRES_PASSWORD=.*/POSTGRES_PASSWORD=$generated_password/" .env.example > .env
  unset generated_password
fi
docker compose --env-file .env -f infra/docker/compose.yaml up --build --wait
```

**Windows 11:** WSL2 Ubuntu va Docker Desktop (WSL2 integratsiyasi yoqilgan) kerak. Buyruqlarni Ubuntu oynasida, loyihani `/mnt/c` da emas, `~/` ichida saqlab ishlating. GPU shart emas.

Tashqi tizimlarni ulash va ikki bosqichli kirish uchun `.env` ga qo‘shing:

```sh
NAZAR_SECRET_KEY=...            # openssl rand -hex 32; nusxasini saqlang
DATASOURCE_ALLOWED_CIDRS=...    # masalan 192.168.1.0/24; bo‘sh bo‘lsa tashqi ulanish yo‘q
```

| Manzil | Vazifasi |
| --- | --- |
| http://127.0.0.1:3000 | O‘zbekcha demo dashboard. Ruscha versiya uchun `/ru`, inglizcha uchun `/en` ni oching. |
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

Hisobga tajriba rejimini ham biriktirish mumkin: `--mode easy`, `--mode professional` (standart) yoki `--mode expert`. Foydalanuvchi tizimga kirganda shu rejim ochiladi. Keyinroq o‘zgartirish uchun: `python -m sentinel_api.accounts set-mode demo-user expert`. Rejim faqat ko‘rinish darajasi; nima qilish mumkinligini serverdagi rol (admin yoki viewer) belgilaydi.

Tashkilot va hisoblarni webdan boshqarish uchun platforma operatori kerak: `python -m sentinel_api.accounts grant-operator <nom>`. Batafsil: [docs/PLATFORM_ADMIN.md](docs/PLATFORM_ADMIN.md).

Kirishdan keyin bosh sahifa ikki ustun va oltita yo‘nalishdan iborat (Monitoring: Ogohlantirishlar, Tizimlar holati, Kiberxavfsizlik; Amaliy ishlar: Tizimlarni boshqarish, Blue Team, Red Team). Har bir sahifaning tuzilmasi va qabul mezonlari: [docs/NAZAR_NAVIGATION.md](docs/NAZAR_NAVIGATION.md).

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


## Enterprise UI v2
Three experience modes (Easy / Professional / Expert), eight themes, command palette (Ctrl+K) and honest data labelling. See `docs/UI_V2.md`, `docs/DESIGN_SYSTEM.md`, `docs/CAPABILITY_MATRIX.md`, `docs/ROADMAP.md` and `docs/ARCHITECTURE_V3.md`.

## AI bilimlar markazi va AI modellar boshqaruvi

AI sukut bo‘yicha o‘chirilgan (`AI_PROVIDER=disabled`). Platforma AI’siz ham to‘liq ishlaydi: hujjat yuklash, kalit so‘z qidiruvi, monitoring va inventar modelga bog‘liq emas. API ishga tushganda `005_knowledge.sql` migratsiyasi pgvector kengaytmasini va bilimlar jadvallarini qo‘shadi. PostgreSQL image’i endi `infra/docker/postgres` ichida xuddi shu Alpine asosda, tekshirilgan pgvector manbasidan yig‘iladi. Mavjud volume’lar saqlanadi.

Mahalliy modellar bilan ishlatish (taxminan 3,7 GB yuklanadi):

```sh
# .env ichida AI_PROVIDER=ollama ni belgilang
docker compose --env-file .env -f infra/docker/compose.yaml --profile ollama up -d --build --wait
docker compose --env-file .env -f infra/docker/compose.yaml exec ollama ollama pull qwen3:4b
docker compose --env-file .env -f infra/docker/compose.yaml exec ollama ollama pull bge-m3
```

Ollama’da autentifikatsiya yo‘q. Shuning uchun uning porti hostga ochilmaydi va unga faqat `api` servisi yopiq `ai` tarmog‘i orqali ulanadi. GPU uchun ikkala buyruqqa `-f infra/docker/compose.gpu.yaml` qo‘shing. Oflayn sinov uchun `AI_PROVIDER=mock` qo‘ying: u model chaqirmaydi va har doim bir xil javob qaytaradi.

**AI bilimlar markazi** (`/uz/knowledge`) PDF va TXT fayllarni 10 MB gacha qabul qiladi. Fayl alohida, resurslari cheklangan jarayonda tahlil qilinadi va asl faylning o‘zi saqlanmaydi. Javoblar faqat topilgan parchalarga asoslanadi, `[S1]` ko‘rinishida manba va sahifa ko‘rsatiladi. Dalil yetarli bo‘lmasa, modelga so‘rov yuborilmaydi. Ko‘rsatmaga o‘xshash matn (prompt injection) modelga berilmaydi. Hujjat yuklash modelni o‘qitmaydi. Faqat `admin` yuklaydi va o‘chiradi, `viewer` qidiradi va savol beradi. Ma’lumotlar tashkilotlar orasida ajratilgan.

**AI modellar boshqaruvi** (`/uz/ai-models`) provayder holatini, o‘rnatilgan modellarni, GPU ulushini, cheklovlarni va 24 soatlik token sarfini ko‘rsatadi. Admin tashkilot uchun model tanlaydi.

Batafsil: [AI_KNOWLEDGE.md](docs/AI_KNOWLEDGE.md). Pentest markazi, AI xavfsizlik qalqoni, uzluksiz o‘rganish va laboratoriya dizayni: [ARCHITECTURE_V4.md](docs/ARCHITECTURE_V4.md).

## AI Defense (4-zona)

API ishga tushganda `025_ai_defense.sql` migratsiyasi mavjud ma'lumotlarga tegmasdan AI tahdidlari, AI aktivlari va AI Firewall siyosati jadvallarini qo'shadi. Bosh sahifadagi **AI Defense** plitkasi zonani ochadi:

- **AI Firewall** (`/ai-shield`): Monitor, Alert, Block, Redact va Require approval rejimlari, matnni tekshirish konsoli. Deterministik ishlaydi: model ham, internet ham chaqirilmaydi.
- **AI tahdidlari** (`/ai-defense/events`): prompt matni saqlanmaydi, faqat SHA-256 va masklangan parcha. Tahdiddan bir bosishda umumiy insident ochiladi.
- **AI aktivlari va shadow AI** (`/ai-defense/assets`): tasdiqlanmagan AI xizmatlari va har biri uchun tushuntirilgan xavf.
- **Demo Mode**: aniq belgilangan namunaviy ma'lumotlar. Real raqamlarga hech qachon qo'shilmaydi.

Har bir talabning holati: [docs/AI_DEFENSE.md](docs/AI_DEFENSE.md).
