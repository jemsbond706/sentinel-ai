# AI Defense: 4-zona

AI Defense Nazar'ning to'rtinchi zonasi (System status, Blue Team va Red Team bilan bir qatorda). Bu hujjat qanday qurilganini va master promptdagi har bir bo'lim hozir qaysi holatda ekanini yozadi. Holat belgilari:

- **IMPLEMENTED AND VERIFIED**: kod yozilgan va haqiqiy stekda avtomatik test bilan tekshirilgan
- **IMPLEMENTED — MOCK TESTED**: ishlaydi, lekin faqat sintetik ma'lumot bilan tekshirilgan
- **REQUIRES CONFIGURATION**: kod bor, ishlashi uchun sozlash yoki kalit kerak
- **NOT IMPLEMENTED**: hali yo'q (keyingi bosqichlar)

## Arxitektura (Phase 1)

Yangi servis yaratilmagan. Hammasi mavjud modulli monolit ichida, mavjud auth, tashkilot (tenant), audit va incident tizimlaridan foydalanadi.

| Qism | Fayl | Vazifasi |
|---|---|---|
| Migratsiya | `apps/api/sentinel_api/migrations/025_ai_defense.sql` | `ai_events`, `ai_assets`, `ai_firewall_policy`. Faqat qo'shimcha, mavjud jadvallar o'zgarmaydi. Qayta qo'llash xavfsiz (idempotent) |
| Detektorlar | `apps/api/sentinel_api/ai_guard.py` | Deterministik. Mavjud `rag.INJECTION_PATTERNS` va `dlp` qayta ishlatiladi. Model ham, tarmoq ham chaqirilmaydi |
| API | `apps/api/sentinel_api/ai_defense.py` | `/ai-defense/*`. Tenant izolyatsiyasi, viewer faqat o'qiydi, audit `activity` logiga yoziladi |
| Web | `apps/web/app/[locale]/ai-defense/**`, `ai-shield` | Zona hub'i, tahdidlar, AI aktivlari, AI Firewall. Uch til (uz/ru/en) |

### API

| Metod | Yo'l | Rol |
|---|---|---|
| GET | `/ai-defense/overview?days=14` | member. Faqat real raqamlar; demo alohida `demo` maydonida |
| GET | `/ai-defense/events?status&severity&category&demo` | member |
| POST | `/ai-defense/events/{id}/status` | admin. `false_positive` sabab talab qiladi |
| POST | `/ai-defense/events/{id}/incident` | admin. Umumiy incident navbatida `INC-xxxx` ochadi (yagona Incident ID) |
| GET/POST/PUT/DELETE | `/ai-defense/assets[/{id}]` | o'qish: member, yozish: admin |
| GET/PUT | `/ai-defense/policy` | o'qish: member, yozish: admin |
| POST | `/ai-defense/inspect` | admin. Daqiqasiga 60 ta (tashkilot bo'yicha) |
| PUT | `/ai-defense/demo` | admin. Demo Mode yoqiladi yoki o'chiriladi |

### Maxfiylik qarorlari

- Prompt yoki javob matni **hech qachon saqlanmaydi**. Saqlanadigani: SHA-256, uzunlik va sir hamda shaxsiy ma'lumotlari yashirilgan (masklangan) 300 belgilik parcha. Smoke test buni tekshiradi: GitHub token bazada ham, loglarda ham uchramaydi.
- Demo ma'lumotlar `source='demo'` va `is_demo=true` bilan belgilanadi (DB `CHECK` cheklovi bilan). Real raqamlarga qo'shilmaydi, ulardan real insident ochib bo'lmaydi.
- AI xavf balli shaffof: 100 dan aniq jarimalar ayiriladi va ular ekranda ko'rsatiladi.
- Detektorlar heuristik. UI buni ochiq yozadi: hujumni o'tkazib yuborishi yoki xavfsiz matnni belgilashi mumkin, qarorni odam qabul qiladi.

## Master prompt bo'limlari holati

| # | Bo'lim | Holat |
|---|---|---|
| 2 | 4 ta zona, yagona dizayn va navigatsiya | **IMPLEMENTED AND VERIFIED**: bosh sahifada 4-plitka, zona tablari, breadcrumbs, uz/ru/en |
| 4 | AI Defense dashboard (tahdidlar soni, severity, risk score, dinamika, firewall holati, demo alohida) | **IMPLEMENTED AND VERIFIED** (asosiy qismi). Global Threat Map, real-time stream va AI Assistant: **NOT IMPLEMENTED** |
| 9 | AI Firewall: Monitor / Alert / Block / Redact / Require Approval | **IMPLEMENTED AND VERIFIED**. Quarantine: **NOT IMPLEMENTED**. Aniqlanadi: prompt injection, jailbreak (en/uz/ru), system prompt leak, secret va PII sizishi, token abuse. RAG poisoning, model extraction va denial of wallet: **NOT IMPLEMENTED** |
| 15 | Incident Response bilan bog'lanish | **IMPLEMENTED AND VERIFIED**: AI hodisasidan umumiy `INC-` insident ochiladi, ikki marta ochish rad etiladi |
| 17 | AI Asset Management va Shadow AI | **IMPLEMENTED AND VERIFIED** (qo'lda inventar va har aktiv uchun tushuntirilgan xavf). Loglardan avtomatik aniqlash, AI SBOM va provenance: **NOT IMPLEMENTED** |
| 18 | AI Prompt/Response DLP | **IMPLEMENTED AND VERIFIED** (mavjud `dlp` detektorlari: kalitlar, tokenlar, parollar, karta (Luhn), IBAN, JShShIR, pasport, email, telefon) |
| 27 | Platformaning o'z xavfsizligi | Tenant izolyatsiyasi, RBAC, input validatsiya, body limit, rate limit va audit: **IMPLEMENTED AND VERIFIED** |
| 5, 6 | Threat Intelligence, Darknet/OSINT | **NOT IMPLEMENTED** (mavjud Blue Team threat intel'dan foydalaniladi) |
| 7 | AI NDR (Zeek, Suricata, nDPI...) | **NOT IMPLEMENTED** |
| 8 | AI Agent Security (inventar, kill switch...) | **NOT IMPLEMENTED** (agentlarni hozircha `agent`/`mcp_server` turidagi aktiv sifatida ro'yxatga olish mumkin) |
| 10–14 | Deepfake, AI phishing, Sandbox, Honeypot, Forensics | **NOT IMPLEMENTED** |
| 16 | AI Security Testing (PyRIT, Garak...) | **NOT IMPLEMENTED** |
| 19–22 | Hybrid AI provayderlari, RAG, Threat Map, AI Assistant | Mavjud AI Gateway va Knowledge (RAG) bor. AI Defense'ga ulanishi: **NOT IMPLEMENTED** |
| 25, 26, 28, 29 | Marketplace, Community/Enterprise, K8s, hisobotlar | **NOT IMPLEMENTED** |

## Tekshiruv

Lokal muhitda Docker'siz yig'ilgan to'liq stekda (PostgreSQL 16 + pgvector, Redis, API, worker'lar, standalone web) bajarildi:

- `ruff check`, `ruff format --check`, API unit **315/315** (shundan 18 tasi yangi: detektorlar, siyosat qarorlari, risk, rollar va validatsiya)
- web `eslint`, `tsc`, `test:unit` **37/37** (uch tilda kalitlar mosligi), `next build`
- `ai-defense-smoke.mjs` **3/3**: siyosat rejimlari, maskalash, viewer faqat o'qiydi, tashkilotlararo izolyatsiya, insident yaratish, Demo Mode ajratilishi, xom sir saqlanmasligi
- Brauzer testlari **30/30** (`ai-defense-browser.mjs` bilan): zona, firewall konsoli, tahdidlar, aktivlar, viewer, uz/ru, 360 px ekranda gorizontal toshish yo'q
- Migratsiya ikki marta ketma-ket qo'llandi va xatosiz o'tdi

Bu yerda tekshirilmagan: Docker Compose tarmoq izolyatsiyasi qadami (lokal Docker daemon yo'q). Uni CI tekshiradi.

## Rollback

Hammasi qo'shimcha o'zgarish. Kodni orqaga qaytarish uchun PR revert qilinadi. Bazadan olib tashlash kerak bo'lsa:

```sql
DROP TABLE IF EXISTS ai_events, ai_firewall_policy, ai_assets;
```

Mavjud jadvallarga tegilmagan. `incidents` faqat yangi qatorlar oladi.
