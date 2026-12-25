# Arxitektura

Next.js (brauzer uchun yagona manzil) → FastAPI → PostgreSQL va Redis. Alohida jarayonlar: monitoring, syslog, analyzer, agent, intel, telegram, webscan va yangi `intelligence` (integratsiyalarni o‘qish, kunlik ballar, self-healing).

- Brauzer sessiya tokenini ko‘rmaydi: `/api/nz/*` faqat ruxsat etilgan yo‘llarni uzatadi, yozuvda Origin tekshiriladi.
- Har so‘rovda `permissions.py`: marshrut → modul va amal → rol matritsasi → yo‘nalish → filial doirasi. Jadvalda yo‘q marshrut 403.
- `passport.estate()` barcha qurilma faktlarini bitta so‘rovda yig‘adi. Pasport, qamrov, ballar, Purple va hisobotlar shundan foydalanadi, shuning uchun raqamlari bir xil.
- Bilimlar grafi alohida baza emas, PostgreSQL jadvallaridan yig‘iladi. 10 000 qurilmada bu yetarli bo‘ldi, graf bazasi qo‘shilmadi.
- Migratsiyalar har ishga tushishda qayta bajariladi va takrorlashga chidamli.

| Mavzu | Hujjat |
|---|---|
| Yo‘nalishlar | `WORKSPACE_ARCHITECTURE.md` |
| Integratsiya va plugin | `INTEGRATION_STATUS.md`, `PLUGIN_SDK.md`, `OPEN_SOURCE_INTEGRATION_MATRIX.md` |
| AI | `AI_ARCHITECTURE.md` |
| Modullar | `SECURITY_PASSPORT.md`, `DIGITAL_TWIN.md`, `PURPLE_INTELLIGENCE.md` |
| Huquqlar | `ROLE_MATRIX.md`, `PERMISSION_MATRIX.md` |

## Yagona ma’lumot modeli

Tashqi yozuvlar 4 turga keltiriladi: hodisa, aktiv, indikator, topilma. Nomlar OCSF va ECS tushunchalariga yaqin (`source.ip`, `event.category`, `device.name`), lekin to‘liq OCSF moslik yo‘q. Har yozuvda tashkilot, manba, vaqt, qabul qilingan vaqt va takrorni aniqlovchi xesh bor.
