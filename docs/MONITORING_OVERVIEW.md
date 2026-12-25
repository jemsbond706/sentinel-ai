# Monitoring va tezkor xavfsizlik hodisalari markazi (1-bosqich)

`/{locale}/monitoring` sahifasi. Maqsad: rahbar 5 soniyada umumiy holatni tushunadi, administrator eng muhim
signalni ko‘rib, bir bosishda manbasi, ta’sirlangan qurilma va mavjud dalillarni ochadi.

Bu bosqich `apps/web` bilan cheklangan. Backend, ma’lumotlar bazasi, rollar va xavfsizlik siyosati saqlangan.

Halqa markazidagi son va to‘rtta holat ulushi `/live/system` javobining `totals` maydonidan olinadi.
Jami nol bo‘lsa yoki ma’lumot kelmasa, halqa chizilmaydi. Yonidagi matnda sonlar va holatlar
ko‘rsatiladi. Kichik ekranda **Signallarga o‘tish** tugmasi fokusni oqim sarlavhasiga ko‘chiradi.
Sig‘magan nomning to‘liq matni signalni tanlaganda tafsilot panelida ochiladi.

Inventardan chiqarilgan sintetik qurilma collector siyosatida qolishi mumkin. Collector.py dagi
192.0.2.1 – 192.0.2.6 nishonlari uchun administrator o‘chirishni alohida tasdiqlaydi. Qolgan nishon
bo‘lmasa, collectorni ham o‘chirish kerak. Noma’lum yoki buzilgan qatorni avtomatik o‘chirish mumkin emas.
Alert yopilgan vaqt yonidagi izoh auditga tayanadi. Sabab noma’lum bo‘lsa, «Yopilgan» yozuvi chiqadi.
Grafik chegarasidan tashqarida faollik bo‘lsa, grafik o‘rniga ma’lumot yetishmasligi ko‘rsatiladi.
Sessiya javobi o‘qilmasa ham, kirishni rad etgan manbaning oldingi nusxasi olib tashlanadi.

Bitta sessiyada kechikib kelgan javob alertning tasdiqlangan yopilish yoki qabul qilish vaqtini
bekor qilmaydi. Bildirishnomalar ham shu ro‘yxatdan olinadi. Audit so‘rovida sessiya belgisi
APIga murojaatdan avval tekshiriladi. Qurilma uchun yangi namuna va manbaning holati hisobga olinadi.
Uzilishdan keyin rolning birinchi tasdiqlanishi takroriy so‘rovga sabab bo‘lmaydi.

Qurilma, SIEM, incident va bildirishnoma havolalarida sessiyaga bog‘langan yopiq parametr ishlatiladi.
Uni qabul qiluvchi server sahifasi ochadi. Boshqa hisobda eski havola filtrsiz sahifaga olib boradi.
Joriy sessiyada yangi oynadan ham ro‘yxatdan tashqaridagi audit ochiladi. Bu parametr kirish huquqini
bermaydi. API odatdagidek tashkilot va rolni tekshiradi. Sessiya almashayotganida avtomatik va qo‘lda
yangilash to‘xtatiladi.
So‘rovlarning ketma-ketligi boshlanish vaqti, namuna yangiligi javob olingan vaqt bilan tekshiriladi.
Sessiya o‘zgarganini audit aniqlasa, yangi sahifa barcha manbalarni bitta so‘rov davrida yuklaydi.
Alert ro‘yxatdan tushib qolsa ham, audit tasdiqlagan yopilish vaqti panelda ko‘rsatiladi.
Yangi reja tekshiruvida uzilish aniqlansa, umumiy holat xavfni ko‘rsatadi. Jonli hisoblar o‘z
manbasidan olinadi.

Alertning aktiv havolasi qurilmalar ro‘yxati vaqtincha mavjud bo‘lmasa ham ID orqali ochiladi.
Ro‘yxatdan chiqqan SIEM hodisasining manzil filtri faqat joriy tanlov uchun saqlanadi.
Panel yopilganda, kirish rad etilganda yoki sessiya almashganda tanlov tozalanadi.

Ilgari yuborilgan alert havolalari hamon ochiladi. Panel ochilganda va alert qabul qilinganda
brauzer manziliga identifikator o‘rniga joriy sessiyaga bog‘langan parametr yoziladi. Boshqa hisobdan
sahifani qayta yuklash eski audit identifikatorini APIga yubormaydi.

Status panellari, bosh sahifa, topologiya, incident va alertlar ro‘yxati ham shu sessiyaga
bog‘langan monitoring havolalaridan foydalanadi. Topilmagan tarixiy ID URLda saqlanmaydi.

## 1. Tuzilma

Sahifa yuqoridan pastga:

1. Sarlavha (`InventoryShell`), oxirgi yangilanish vaqti, «N ta yangi signal» belgisi va yagona yangilash boshqaruvi.
2. Umumiy holat: bitta xulosa (daraja), tasdiqlangan raqamlardan tuzilgan qisqa jumlalar va 6 ta KPI.
3. Signallar: «Muhim» va «So‘nggi» yorliqlari, filtrlar, lokal qidiruv.
4. 24 soatlik faollik grafigi (jadvali bilan) va qurilmalar holati; sintetik qurilmalar ro‘yxati.
5. Alertlar, audit havolasi va ruxsatli amallar.
6. Tekshiruv jadvali va collector sozlamalari.

Fayllar:

| Fayl | Vazifasi |
| --- | --- |
| `app/[locale]/monitoring/page.tsx` | Server sahifa: manbalarni parallel yuklaydi, `?alert=` ni tekshiradi, sessiya va natija xabarini uzatadi |
| `app/[locale]/monitoring/loading.tsx` | Yuklanish holati (skelet) |
| `app/monitoring/model.ts` | Sof model: tekshirish, hisoblash, saralash, birlashtirish. Bog‘liqliksiz, unit-test qilinadi |
| `app/monitoring/load.ts` | Server yuklovchi: `loadSnapshot()`, `loadAudit(id)` |
| `app/monitoring/MonitoringCenter.tsx` | Klient qismi: holat, yangilanish, tanlash, bloklar |
| `app/monitoring/Overview.tsx` | Umumiy holat va KPIlar |
| `app/monitoring/SignalFeed.tsx` | Signallar oqimi, filtrlar, qidiruv |
| `app/monitoring/SignalDetails.tsx` | Tafsilot paneli (`<dialog>`) |
| `app/monitoring/monitoring.module.css` | Uslublar (faqat `theme.css` tokenlari) |
| `app/monitoring-refresh.tsx` | Yagona yangilash boshqaruvi va interval saqlash |
| `app/monitoring-copy.ts` | uz / ru / en matnlari (`center` bo‘limi) |
| `app/api/monitoring/overview/route.ts` | Yangilanish uchun bir xil origin’dagi, faqat o‘qiydigan JSON |
| `app/api/monitoring/alerts/[id]/events/route.ts` | Tanlangan alert auditi (faqat qat’iy UUID) |

O‘zgarmagan va qayta ishlatilgan: `InventoryShell`, `inventoryRequest`, `load`/`loadMonitoring` (`api.ts`),
`scheduleMonitoring`, `saveCollector`, `acknowledgeAlert`, `CollectorPanel`, `HourlyChart`
(`viz/Timeline.tsx`), `Submit`, `Icon`, global klasslar (`panel`, `chip`, `btn`, `device-list` va boshqalar).

Umumiy (boshqa sahifalar ham ishlatadigan) fayllardagi o‘zgarishlar:

- `api.ts`, `alert-rows.ts` → `loadAlerts` javob shaklini tekshiradi (`alertRows`): massiv bo‘lmagan 200 javob
  (`null`, obyekt) ham, ichida alert bo‘lmagan bitta element (`[null]` kabi) bo‘lgan ro‘yxat ham shu manbaning
  xatosi. Element tashlab yuborilmaydi: aks holda noma’lum sonli alert «0 ta alert» bo‘lib ko‘rinardi. Bu
  ro‘yxatni har sahifadagi `AppShell` ham o‘qiydi, shu sababli tekshiruv bir joyda. So‘rov soni o‘zgarmagan.
- `session.ts` → `sessionScope()`: sessiya tokenining belgilangan SHA-256 xeshidan 16 ta hex belgi (yoki
  sessiyasiz `null`). Qaytarib bo‘lmaydi, hech narsaga ruxsat bermaydi; faqat «sessiya almashdimi» degan
  savolga javob beradi (8-bo‘lim).
- `shell/ShellClient.tsx`, `shell/alert-access.ts`, `ui-copy.ts` → bildirishnomalar menyusi: Monitoring sahifasi
  alertlar rad etilganini yoki sessiya almashganini bilganda brauzer ichidagi `nazar:alerts-revoked` hodisasini
  yuboradi; menyu o‘sha zahoti alert nomlari va sonini olib tashlaydi va «ma’lumot mavjud emas» matnini
  ko‘rsatadi. Ruxsat qaytsa, menyu yangilash javobidagi ro‘yxatni ko‘rsatadi.
- `viz/Timeline.tsx`, `zones-env.css` → `HourlyChart` ga ixtiyoriy `withDate` qo‘shildi. Faqat Monitoring
  ishlatadi; boshqa sahifalarda ko‘rinish o‘zgarmagan (standart `HH:mm`).
- `collector-panel.tsx` → ixtiyoriy `editable` va `partial`. Berilmasa avvalgidek ishlaydi. Tahrirlab
  bo‘lmaydigan holatda `<form>` umuman chizilmaydi.

`ActivityChart` (`glance.tsx`) server komponenti bo‘lgani uchun klient yangilanishini kuzata olmaydi. Shu sababli
Monitoring uning ostidagi `HourlyChart` ni o‘sha uchta seriya bilan bevosita ishlatadi. `ActivityChart` va boshqa
sahifalar (24 ustun) o‘zgarmagan. 25 ustunda birinchi va oxirgi ustun bir xil soatga (`HH:00`) to‘g‘ri keladi,
shu sababli Monitoring `withDate` bilan har ustun va jadval qatoriga sanani ham yozadi (`YYYY-MM-DD HH:00`) va
grafik ostida oraliqning birinchi va oxirgi soatini ko‘rsatadi.

## 2. Manbalar va API maydonlari

Barcha so‘rovlar serverda `inventoryRequest` orqali ketadi: foydalanuvchining o‘z sessiyasi, 5 soniyalik
timeout, keshsiz. Tashkilot va rolni faqat API belgilaydi.

| Manba (kalit) | So‘rov | O‘qiladigan maydonlar |
| --- | --- | --- |
| `overview` | `GET /monitoring` | `role`, `synthetic`, `schedule.{enabled,interval_seconds,last_run,next_run}`, `assets[].{id,name,address,reachable,latency_ms,observed_at}` |
| `alerts` | `GET /monitoring/alerts?limit=100` | `id`, `asset_id`, `device_name`, `opened_at`, `acknowledged_at`, `resolved_at` |
| `system` | `GET /live/system` | `totals.{devices,up,down,stale,unknown,channels_alive,channels}`, `observed_at`, `truncated`, `devices[].{id,name,ip,state,latency_ms,observed_at,simulated,vendor}` |
| `summary` | `GET /siem/summary?hours=24` | `counts.attack`, `timeline[].{hour,attacks,severe,problems}` |
| `events` | `GET /siem/events?family=attack&hours=24&limit=50` | `events[].{id,occurred_at,severity,name,category,vendor,device,source,src_ip,dst_ip,src_port,dst_port,action,repeats}`, `next` |
| audit | `GET /monitoring/alerts/{id}/events` | `kind`, `occurred_at` (faqat alert tanlanganda) |
| collector | `GET /collector` | `role`, `enabled`, `targets[].{address,protocol}`, `devices[].{name,address,protocol,observed_at,reachable,error}` (`parseCollector`; shartnomaga mos kelmagan element panelga uzatilmaydi va `complete: false` qo‘yiladi) |

Brauzerga ataylab olib chiqilmaydi: SIEM `message` (xom log satri) va audit `actor_id`.

**Yaroqsiz element — xato, qisqaroq ro‘yxat emas.** Ro‘yxat ichidagi bitta element shartnomaga mos kelmasa
(`null`, son, identifikatorsiz obyekt), o‘sha ro‘yxat ishlatilmaydi:

| Ro‘yxat | Yaroqsiz element bo‘lsa |
| --- | --- |
| `alerts`, `events[]`, `/live/system` `devices[]`, `/monitoring` `assets[]`, audit | butun manba — xato |
| `summary.timeline[]` (soat o‘qilmaydi yoki `attacks` / `severe` / `problems` dan biri yo‘q yoki son emas) | `timeline` «Ma’lumot mavjud emas»; kesim yaroqli bo‘lsa manba «qisman» |
| collector `targets[]` / `devices[]` | qolganlari faqat o‘qish uchun ko‘rsatiladi, `complete: false`, forma chiqmaydi |

Yo‘q hisob nolga aylantirilmaydi (`?? 0` yo‘q). Haqiqiy bo‘sh massiv esa haqiqiy «yo‘q» (0 ta alert, sokin
kun). `family` boshqa bo‘lgan SIEM qatori xato emas — sahifa uni so‘ramagan, u shunchaki olinmaydi.

Ikki xil shartnoma bor va har birining o‘z validatori bor:

| Yo‘nalish | Shakl | Validator |
| --- | --- | --- |
| backend → server (`load.ts`) | `[{ kind, occurred_at, actor_id }]` | `parseAudit` |
| ilova route’i → brauzer (`/api/monitoring/alerts/{id}/events`) | `{ scope, events: [{ kind, occurredAt }] }` | `parseAuditBody`, `bodyScope` |
| ilova route’i → brauzer (`/api/monitoring/overview`) | `{ at, receivedAt, scope, overview, alerts, alertsCapped, system, summary, events, collector }` | `readSnapshot` (`scope` siz javob ishlatilmaydi) |

Vaqt maydonlarida kalendar sanasi va soat tekshiriladi. Saralashda mikrosekundlar hisobga olinadi.
Yangi yozuvlar soni joriy ro‘yxatdagi kalitlargagina tegishli. Avval ko‘rilgan kalitlar alohida saqlanadi.
Qidiruv faqat signal sarlavhasi va qurilma nomiga qaraydi. Panel ochgan element yo‘qolgan bo‘lsa, yopilganda
fokus signallar bo‘limining faol tugmasiga qaytadi. Collector 401 javobi ham sessiya tekshiruvini boshlaydi.

Bevosita havola (`?alert=`) va sahifa ichida bosish bir xil audit vaqtlarini ko‘rsatadi.
Brauzerdan so‘ralgan audit javobidagi `scope` joriy sessiyaga mos kelishi kerak. Vaqtinchalik xatoda
ochiq alert tarixi keyingi muvaffaqiyatli yangilanishda qayta olinadi. Boshqa sessiya tarixini ko‘rsatish
taqiqlangan.

## 3. Hisoblash

- **Qurilmalar.** Jami va holatlar faqat `totals` dan olinadi. Ro‘yxat uzunligidan hech qachon hisoblanmaydi.
  `totals` dagi istalgan qiymat butun nomanfiy son bo‘lmasa, manba yaroqsiz deb topiladi.
  Holatlar yig‘indisi qurilmalar soniga teng kelmasa yoki faol kanallar jami kanallardan ko‘p bo‘lsa,
  manba yaroqsiz hisoblanadi. Ko‘rsatilayotgan ro‘yxatdagi har bir holat soni ham o‘z jamidan oshmasligi kerak.
- **Signallar (24 soat).** `counts.attack` dagi beshta daraja (`critical`, `high`, `medium`, `low`,
  `information`) yig‘indisi. «Kritik + yuqori» = `critical + high`. Yaroqli kesimda yo‘q daraja 0. Kesim yo‘q,
  qiymati butun nomanfiy son emas yoki unda beshtadan boshqa kalit bo‘lsa, butun kesim «Ma’lumot mavjud emas»:
  noma’lum daraja jami songa qo‘shilmaydi. `repeats` hodisa soniga qo‘shilmaydi.
- **`/siem/summary` yaroqliligi.** Na yaroqli kesim, na `timeline` massivi bo‘lgan javob (`{}` kabi) manba
  xatosi. Ikkisidan biri yaroqli bo‘lsa u ishlatiladi, ikkinchisi «Ma’lumot mavjud emas» bo‘lib qoladi.
  Har bir soatda yuqori xavfli hodisalar soni jami hodisalar sonidan oshmasligi kerak.
  Grafik va kesimdagi jami yoki yuqori xavf sonlari farq qilsa, ikkalasi ham noma’lum bo‘ladi. Bunday holatda
  yashil xulosa chiqmaydi. Grafikdagi yuqori xavf ham umumiy holatda aks etadi.
- **Alertlar.** Takroriy ID bitta hisoblanadi. 100 talik chegara dastlabki javobdan aniqlanadi. Ochiq = `resolved_at` yo‘q. Qabul qilinmagan = ochiq va `acknowledged_at` yo‘q. Hisob yuklangan
  sahifa (ko‘pi bilan 100 ta) ichida; 100 ta qaytsa qamrov matni chiqadi.
- **Umumiy daraja** (`centerStatus` → `overallStatus`):
  - `critical` — javob bermayotgan qurilma bor yoki `critical + high > 0`;
  - `warning` — eskirgan tekshiruv (`stale > 0`), hali tekshirilmagan qurilma (`unknown > 0`), ishlamayotgan
    ma’lumot kanali (`channels_alive < channels`) yoki ochiq alert bor;
  - `normal` — faqat hammasi tasdiqlanganda: **beshala** manba (`overview`, `alerts`, `system`, `summary`,
    `events`) aynan oxirgi yangilanishda muvaffaqiyatli javob bergan, hech biri «Eskirgan» emas, `summary`
    ning ikkala yarmi (kesim va `timeline`) yaroqli, muammo yo‘q va `up == devices`;
  - `unknown` — muammo topilmagan, lekin biror manba javob bermagan, rad etgan, qisman javob bergan, ma’lumot
    eskirgan yoki `totals` o‘zaro mos emas.
  Signallar oqimi (`events`) yoki `/monitoring` (`overview`) ishlamasa ham «Hammasi joyida» chiqmaydi. Eskirgan
  yoki to‘liq bo‘lmagan ma’lumot muammoni ko‘rsatishi mumkin (qizil/sariq saqlanadi), lekin yashilni tasdiqlay
  olmaydi. Noma’lum qiymat nolga aylantirilmaydi.
- **Rahbar xulosasi** faqat javob bergan manbalar raqamlaridan tuziladi; ma’lumoti yo‘q yoki to‘liq bo‘lmagan
  barcha manbalar nomi alohida yoziladi.
- **Simulyatsiya.** Qurilmalar ro‘yxati har bir satrdagi `simulated` belgisini ko‘rsatadi. Alert qurilma IDsi orqali ajratiladi. Jonli ro‘yxatda qurilma haqiqiy deb tasdiqlansa, uning alertiga simulyatsiya belgisi qo‘yilmaydi. Sintetik ro‘yxat faqat o‘z qurilmalarini tasdiqlaydi. Aralash va noma’lum manbalar alohida belgilanadi.
- Panel ochilganda tasdiqlangan auditdagi yopilish va qabul qilish vaqti ham ro‘yxatga qo‘shiladi. Eski ochiq alertni qayta qabul qilish tugmasi olib tashlanadi.
- Jonli ro‘yxatga kirmagan qurilmaning rejalashtirilgan tekshiruvi 15 daqiqadan oshsa, holati eskirgan deb belgilanadi. Vaqt bo‘lmasa, holat noma’lum.

## 4. Limitlar

| Limit | Qiymat | Sahifadagi ifodasi |
| --- | --- | --- |
| Alertlar | 100 (`ALERT_LIMIT`) | «yuklangan 100 ta alert doirasida: avval ochiqlari, keyin yopilganlari…» |
| SIEM signallari | 50 (`EVENT_LIMIT`), `next` bo‘lsa davomi bor | «tizimga eng oxirgi yozilgan N ta signal (yozuv raqami bo‘yicha…)» |
| Qurilmalar ro‘yxati | 120 (`DEVICE_LIST_LIMIT`) | `truncated` bo‘lsa «ro‘yxat qisman: jami M tadan N tasi» |
| Qurilmalar hisobi | 5000 (`DEVICE_COUNT_LIMIT`) | professional/expert rejimida izoh |
| «Muhim» yorlig‘i | Har sahifada 8 qator (`IMPORTANT_ROWS`) | «M tadan 8 tasi ko‘rsatilmoqda» |
| «So‘nggi» yorlig‘i | Har sahifada 20 qator (`LATEST_PAGE`) | Oldingi va keyingi sahifa |
| Alertlar ro‘yxati | Har sahifada 5 qator | Faqat yuklangan yozuvlar doirasida |
| Grafik | 25 ustun (`CHART_COLUMNS`) | birinchi va oxirgi ustun — to‘liq bo‘lmagan soat; har ustunda sana va soat |

API yozuvlarni qanday tanlashi (sahifa matni aynan shuni aytadi, «eng yangi» deb va’da bermaydi):

- `/monitoring/alerts`: `ORDER BY (resolved_at IS NOT NULL), opened_at DESC, id` — avval ochiq alertlar, keyin
  yopilganlar; har guruhda ochilgan vaqti bo‘yicha kamayish tartibida. Demak 100 ta ichida barcha ochiq
  alertlar bor (agar ular 100 tadan kam bo‘lsa), yopilganlarning esa bir qismi kirmasligi mumkin.
- `/siem/events`: `ORDER BY id DESC` — tizimga eng oxirgi yozilgan yozuvlar. Bu hodisa vaqti (`occurred_at`)
  bo‘yicha tartib emas: kech yetib kelgan eski hodisa ro‘yxatga kiradi, undan yangiroq vaqtli, lekin avval
  yozilgan hodisa esa kirmasligi mumkin. Sahifa yuklangan yozuvlarni o‘zi vaqt bo‘yicha saralaydi.

## 5. Signallar oqimi va saralash

- Kalit `manba:ID` (`siem:123`, `alert:<uuid>`). Bir xil ID ikki manbada ikki alohida yozuv; takroriy qator bir marta.
- SIEM signali — qurilma xabar bergan aniqlash; tasdiqlangan buzib kirish deb ko‘rsatilmaydi (izoh sahifada bor).
- Monitoring alertining darajasi yo‘q va uydirilmaydi; o‘rniga holati ko‘rsatiladi (ochiq / tasdiqlangan / yopilgan).
  Sarlavha holatga mos: ochiq va qabul qilingan alert — «{qurilma} javob bermayapti», yopilgan alert —
  «{qurilma}: javob bermaslik alerti yopilgan».
- **Muhim:** `critical`, so‘ng `high`, so‘ng ochiq va qabul qilinmagan alertlar. Har guruhda vaqt kamayishi
  bo‘yicha, teng vaqtda kalit bo‘yicha (barqaror). Qabul qilingan va yopilgan alertlar bu yerda chiqmaydi.
- **So‘nggi:** barcha yozuvlar `occurred_at` / `opened_at` bo‘yicha kamayish tartibida; vaqti o‘qilmaganlar oxirida.
- Vaqt UTC ga keltiriladi (`toUtcMs`): zonasiz vaqt UTC deb o‘qiladi. Ko‘rsatish: `YYYY-MM-DD HH:MM:SS UTC`.
- Muhim signal bo‘lmasa «So‘nggi» ochiladi.
- Filtrlar: Barchasi, Xavfsizlik (SIEM), Qurilma (monitoring alertlari), Yuqori xavf (`critical`/`high`).
  Qidiruv nom yoki qurilma bo‘yicha, faqat yuklangan yozuvlar ichida. Filtr KPIlarni o‘zgartirmaydi.

## 6. Tafsilot paneli

- Kompyuterda o‘ng yon panel, 640 px dan tor ekranda to‘liq ekran. Mahalliy modal `<dialog>`: fokus panel
  ichida qoladi (Tab va Shift+Tab panelning birinchi va oxirgi elementi orasida aylanadi), Escape yopadi,
  yopilganda fokus ochgan elementga qaytadi; filtr va aylantirish joyi o‘zgarmaydi.
- Ochiq panel har yangilanishda ro‘yxatdagi shu yozuvning **oxirgi tasdiqlangan** nusxasini ko‘rsatadi (ochilgan
  paytdagi nusxani emas). Alert holati o‘zgarsa (qabul qilindi, yopildi) yoki u ro‘yxatdan chiqsa
  (`alertMark` o‘zgaradi), audit jimgina qayta yuklanadi. Yozuv yuklangan ro‘yxatda qolmagan bo‘lsa, panel
  oxirgi tasdiqlangan nusxani «ro‘yxatda yo‘q» izohi bilan saqlaydi va «Qabul qildim» tugmasi hamda incident yaratish havolasini yashiradi.
  Panel ochiq bo‘lsa, ro‘yxatdan chiqqan alert uchun yaroqli yopilish vaqti tasdiqlanguncha
  keyingi muvaffaqiyatli yangilanishlarda audit so‘raladi. Vaqtinchalik xato avval tasdiqlangan
  qabul qilish vaqtini bekor qilmaydi.
- SIEM: nom, vaqt, daraja, kategoriya, manba, vendor, qurilma, mavjud IP/portlar, action, repeats. Xom log
  ochilmaydi; SIEM sahifasiga havola beriladi.
- Alert: qurilma, manzil, holat, ochilish / qabul qilish / tiklanish vaqtlari va audit hodisalari.
- `?alert=<UUID>`: qat’iy UUID (8-4-4-4-12). Noto‘g‘ri qiymat API ga yuborilmaydi va sahifada xabar chiqadi.
  Ro‘yxatda yo‘q ID uchun mavjud audit ko‘rsatiladi; topilmasa (404) «audit yozuvi topilmadi».
- Bevosita havolada audit sahifa bilan birga keladi. Sahifa ichida tanlanganda `/api/monitoring/alerts/{id}/events`
  dan olinadi; eskirgan (kechikkan) javob yangisini almashtirmaydi.
- SIEM qurilmaga faqat jonli ro‘yxat to‘liq va dolzarb bo‘lib, `device` nomi bitta aktivga mos kelganda bog‘lanadi. Manba nomidan aktiv
  aniqlanmaydi. IP manzili berilmasa ham mavjud port ko‘rinadi.
- Yetishmagan maydon «—». Tanlash hech narsani o‘zgartirmaydi (faqat GET).

Tarixiy alert faqat `asset_id` bo‘yicha qurilmaga bog‘lanadi. Qurilma o‘chirilsa, eski nom saqlanadi.
Shu nomli yangi qurilmaning IP manzili yoki havolasi ko‘rsatilmaydi. Bosh sahifa va alertlar ro‘yxatida
bunday yozuvni tanlash uning auditini ochadi.

## 7. Yangilanish (polling)

Forma yuborilishi va serverdan yangi holat kelishi eski so‘rovni bekor qiladi. Vaqt belgisi yig‘ish
boshlanganda olinadi. Qisman kelgan SIEM xulosasi oxirgi
muvaffaqiyatli vaqtni o‘zgartirmaydi. Yuqori xavfli hodisa xulosa hisoblagichidan oldin kelsa ham umumiy
holat xavf haqida ogohlantiradi.

- Bitta boshqaruv: «Yangilash» tugmasi va interval tanlovi 0 / 30 / 60 / 300 soniya. Dastlab 0 (qo‘lda).
- Tanlov `sessionStorage` dagi `nazar.monitoring.refreshSeconds` kalitida. Faqat 0/30/60/300 qabul qilinadi.
  Ombor ishlamasa tanlov xotirada davom etadi. Hodisa ma’lumotlari brauzer omboriga yozilmaydi.
- Bitta `setInterval`. Yashirin tabda so‘rov yuborilmaydi. So‘rov tugamaguncha yangisi boshlanmaydi.
  Sessiya almashganda, forma yuborilganda yoki server sahifani yangilaganda ketayotgan so‘rov `AbortController` bilan bekor qilinadi va
  uning kech kelgan javobi e’tiborga olinmaydi (8-bo‘lim).
  Forma yuborilgach, server yangilangan sahifani qaytarguncha qo‘lda ham, taymer orqali ham
  yana so‘rov boshlanmaydi.
- Yangilanish `GET /api/monitoring/overview` orqali; sahifa qayta yuklanmaydi, shuning uchun ochiq panel va
  tahrirlanayotgan forma saqlanadi. Server sahifani qayta chizganda ham (`router.refresh()`) klient komponenti
  qayta yaratilmaydi: uning `key` i sessiya belgisi (`scope`), yuklangan vaqt emas. Yangi server ma’lumoti
  mavjud holatga `advanceCenter` orqali qo‘shiladi; panel, filtr, qidiruv, tahrir va «ko‘rilgan» kalitlar
  saqlanadi. Sessiya almashsa `key` o‘zgaradi va hammasi noldan boshlanadi.
- Har manbaning birinchi muvaffaqiyatli javobi boshlang‘ich holat. Keyingi yangi kalitlar «N ta yangi signal»
  ga qo‘shiladi; avval ko‘rilgan kalit qayta sanalmaydi. Sahifa ochiq turgan davrda ko‘rilgan barcha kalitlar
  xotirada saqlanadi (chegara yo‘q, shuning uchun ro‘yxatdan chiqib, keyin qaytgan signal ham qayta
  sanalmaydi). Ro‘yxat faqat xotirada; sahifa qayta ochilganda yoki sessiya almashganda noldan boshlanadi.
- Uzilishda (5xx, timeout, buzilgan javob) har manbaning oxirgi muvaffaqiyatli ma’lumoti va vaqti saqlanadi,
  «Eskirgan» belgisi chiqadi. Rad etishda (403, 401) esa o‘sha manbaning ma’lumoti olib tashlanadi (8-bo‘lim).
  «Oxirgi yangilanish» oltita manba, jumladan collector ham muvaffaqiyatli va to‘liq javob bergan
  oxirgi so‘rovning boshlanish vaqti. Grafik SIEM javobi olingan soatga bog‘lanadi.
  Soat almashganda eski oynaning birinchi ustuni bor va yangi soat bo‘sh bo‘lsa eski oyna saqlanadi.
  `hours=24` qiymati tasdiqlanmagan xulosa ishlatilmaydi. Ochiq alert uchun noto‘g‘ri vaqt belgisi
  kelganda butun ro‘yxat xato hisoblanadi. Yangi signallar tugmasi qidiruv va filtrlarni tozalaydi,
  birinchi yangi yozuv joylashgan sahifani ochadi. Qolgan yozuvlarni sahifalab ko‘rish mumkin.
  Fokus birinchi yangi yozuvga o‘tadi. Shu yozuvlarda keyingi yangilanishgacha «Yangi» belgisi turadi.
- Uch xil xabar bir-biridan ajratilgan (`failureGroups`): «oxirgi muvaffaqiyatli ma’lumot ko‘rsatilmoqda»
  faqat haqiqatan saqlangan eski ma’lumot bo‘lganda (`stale`); birinchi yuklanishdayoq javob bermagan manba
  uchun «ma’lumot olinmadi»; rad etilgan manba uchun «ruxsat yo‘q».
- Vaqtinchalik uzilishda jadval va collector qoralamasi saqlanadi, saqlash tugmasi vaqtincha o‘chadi.
  Ruxsat bekor qilinsa yoki rol almashsa avvalgi qoralama o‘chadi. Alertlar ro‘yxati birinchi bor tiklanganda
  ochiq alertning auditi qayta so‘raladi. Sana diapazonidan tashqaridagi vaqt belgisi grafikni buzmaydi.
  Yangi sessiya aniqlansa, hatto bitta manbaning holati tushunarsiz bo‘lsa ham eski ma’lumotlar olib tashlanadi.
- **401.** Bitta manbaning 401 javobi butun sahifani 401 ga aylantirmaydi. `/api/monitoring/overview` bunday
  holda sessiyani alohida tekshiradi (`currentSession()`): sessiya haqiqatan tugagan bo‘lsa 401 qaytaradi va
  sahifa mavjud kirish jarayoniga yo‘naltiriladi; sessiya tirik bo‘lsa snapshot odatdagidek yetkaziladi va
  faqat rad etgan manbaning ma’lumoti olib tashlanadi — panel, filtr, tahrir va «ko‘rilgan» holati saqlanadi.

## 8. RBAC va xavfsizlik

- Server har bir yozishda so‘rov manbasini tekshiradi. `scheduleMonitoring`, `saveCollector` va `acknowledgeAlert`
  formaga bog‘langan sessiya belgisi bilan joriy sessiyani solishtiradi. Boshqa oynada hisob almashgan bo‘lsa,
  yozish so‘rovi API ga yuborilmaydi. Backend har bir yozish uchun administrator rolini tekshiradi.
- Sessiya almashganda profil, menyudagi eski bildirishnomalar va ochiq tafsilotlar darhol yashiriladi.
  Audit manbasi 401 qaytarsa, server sessiyani alohida tekshiradi. Sessiya amal qilsa faqat ushbu manba
  uchun ruxsat xabari chiqadi. Shu alert uchun takroriy audit so‘rovi yuborilmaydi.
- Sozlamalarda qurilmalar ro‘yxatiga kirmaydigan manzil, takroriy manzil yoki noto‘g‘ri `enabled` qiymati
  bo‘lsa, collector sozlamasi to‘liq hisoblanmaydi. Forma yopiq qoladi. Bitta istisno bor.
  Inventardan chiqarilgan `192.0.2.1`–`192.0.2.6` sintetik manzillarini olib tashlash uchun
  administrator alohida tasdiq berishi kerak.
- Viewer barcha rejimlarda faqat ko‘radi: saqlash, qabul qilish va incident havolasi chiqmaydi.
- Yangi route’lar faqat o‘qiydi, brauzerdan hech narsa uzatmaydi (yo‘llar qat’iy), javoblari `no-store`.
- Matnlar React orqali oddiy matn sifatida chiqadi (`dangerouslySetInnerHTML` yo‘q). Havolalar faqat ichki,
  qiymatlar `encodeURIComponent` bilan.
- Tashkilot izolyatsiyasini backend ta’minlaydi (`org_id`). Frontend sinovidagi mock buni to‘liq isbotlamaydi;
  haqiqiy tekshiruv `monitoring-smoke.mjs` va `security-smoke.mjs` da.

### Ochiq sahifada sessiya, tashkilot yoki rol o‘zgarsa

Sahifa ma’lumotni yangilanishlar orasida ekranda ushlab turadi, shuning uchun «bu kimning ma’lumoti» ni o‘zi
ham kuzatadi:

- Har snapshot va har audit javobi `scope` (sessiya belgisi) bilan keladi. Yangi javobning `scope` i ekrandagi
  ma’lumotnikidan farq qilsa (brauzer boshqa hisob bilan, ehtimol boshqa tashkilotga kirgan):
  `advanceCenter` holatni shu javobning o‘zidan noldan boshlaydi (oldingi sessiyaning hech bir manbasi «oxirgi
  muvaffaqiyatli ma’lumot» sifatida qolmaydi, ko‘rilgan kalitlar va «oxirgi yangilanish» vaqti ham); ochiq
  panel, uning auditi, `?alert=` va ro‘yxat holatlari tozalanadi; serverda oldingi sessiya uchun chizilgan
  jadval formasi va collector bloki yashiriladi; `router.refresh()` sahifani yangi sessiya uchun qayta chizadi.
  Signallar oqimining qidiruv matni, filtri, yorlig‘i va sahifalashi ham tozalanadi (`SignalFeed` ning `key` i
  — `scope`).
- Boshqa sessiya uchun kelgan audit javobi ko‘rsatilmaydi. Bu javob yangilanish so‘rovi hali ketayotgan paytda
  kelsa ham kutilmaydi (`resetScope`): ketayotgan so‘rov bekor qilinadi, ekrandagi barcha ma’lumot va yozish
  boshqaruvlari o‘sha zahoti olib tashlanadi (`blankCenter`), «sessiya almashdi» xabari chiqadi, yangi sessiya
  uchun yangi so‘rov yuboriladi. Bekor qilingan so‘rovning kech kelgan javobi holatga qo‘shilmaydi.
- 403 yoki 401 qaytargan manbaning oldingi ma’lumoti olib tashlanadi va «Eskirgan» deb ko‘rsatilmaydi. Shu
  manbadan ochilgan panel ham yopiladi. Shu manbaga oid yangi signallar hisoblagichdan chiqariladi.
  Ko‘rilgan IDlar saqlanadi. Ruxsat qaytsa, o‘sha signallar qayta sanalmaydi.
- Sessiya almashsa Ctrl+K qidiruvi yopiladi, so‘rov bekor qilinadi va eski natijalar o‘chadi.
  Yangilash muvaffaqiyatli bo‘lganda ochiq alertlar menyusi ham yangilanadi. Avtomatik yangilanish
  o‘chiq bo‘lsa ham qidiruv oynasi va server `X-Session-Scope` qiymatlarini solishtiradi. Mos kelmasa
  `/api/search` ichki qidiruvni bajarmaydi va ochiq sahifa yangi sessiyada qayta yuklanadi.
- Alertlar rad etilganda yoki sessiya almashganda sarlavhadagi bildirishnomalar menyusi ham alert nomlari va
  sonini o‘sha zahoti olib tashlaydi (`shell/alert-access.ts`); server qayta chizgach yangi sessiyaning
  ro‘yxati ko‘rinadi.
- Rol har javobda qayta tekshiriladi. `/monitoring` dagi rol sahifa chizilgandagidan farq qilsa, `/monitoring`
  rad etilsa, yozish boshqaruvlari (jadval formasi, «Qabul qildim»,
  «Incident ochish») darhol yashiriladi. Faqat yangi sessiya yoki tasdiqlangan yangi rol uchun sahifa qayta so‘raladi. Uzilish (timeout, 5xx) rol haqida
  hech narsa demaydi, shuning uchun tahrirlanayotgan forma saqlanadi.
- Collector formasi faqat uchta shart birga bajarilganda chiqadi (`collectorEditable`): `/monitoring` ham,
  `/collector` ham shu so‘rovda muvaffaqiyatli javob berib «admin» degan va collector sozlamasi to‘liq
  o‘qilgan (`complete`). `/monitoring` 403 qaytarib, `/collector` «admin» desa — forma chiqmaydi. Sozlama
  qisman o‘qilgan bo‘lsa ham chiqmaydi: aks holda saqlash o‘qilmagan nishonlarni o‘chirib yuborardi. Bunday
  holda ro‘yxat faqat o‘qish uchun, izoh bilan ko‘rsatiladi va hech qanday yozish so‘rovi yuborilmaydi.
- Bularning hammasi faqat ko‘rsatishga tegishli; har bir yozishni baribir API tekshiradi.

## 9. Xato holatlari

Har manba alohida baholanadi (`ok`, `unauthorized`, `forbidden`, `error`, `offline`):

| Holat | Qachon | Sahifada |
| --- | --- | --- |
| Yuklanish | sahifa ochilayotganda | skelet (`loading.tsx`) |
| Bo‘sh | manba javob berdi, yozuv yo‘q | «Yuklangan signal yo‘q», «Hali ogohlantirishlar yo‘q», 0 qiymatlar |
| Xato | 5xx, buzilgan JSON, kutilmagan shakl, yaroqsiz element | manba nomi + «Manba xato qaytardi»; birinchi yuklanishda «ma’lumot olinmadi» xabari (eskirgan deb emas) |
| Javob yo‘q | 5 soniyadan uzun yoki tarmoq uzilishi | «Manba vaqtida javob bermadi» |
| Qisman | `summary` ning bir yarmi yaroqsiz; collector elementi yaroqsiz | yetishmagan qism «Ma’lumot mavjud emas»; umumiy holat yashil bo‘lmaydi; collector faqat o‘qish uchun |
| Ruxsat yo‘q | 403, yoki sessiya tirik bo‘lgan holda bitta manbaning 401 i | «ruxsat yo‘q» xabari; oldingi ma’lumot olib tashlanadi, «Eskirgan» deyilmaydi |
| Eskirgan | uzilish (5xx, timeout, buzilgan javob), eski ma’lumot bor | «Eskirgan» belgisi va oxirgi muvaffaqiyatli vaqt; umumiy holat yashil bo‘lmaydi |
| Sessiya tugagan | 401 va `currentSession()` sessiya yo‘qligini tasdiqladi | kirish sahifasiga yo‘naltirish |

«Kutilmagan shakl» ga kiradi: massiv o‘rniga `null` yoki obyekt qaytargan alertlar ro‘yxati, `[null]` kabi
yaroqsiz elementli ro‘yxat, `{}` qaytargan SIEM xulosasi, ro‘yxatlari massiv bo‘lmagan collector. Bular
sahifani yiqitmaydi va bo‘sh natija yoki qisqaroq ro‘yxat deb ham ko‘rsatilmaydi.

Umumiy holat beshala manbaga qaraydi: har qaysi biri ishlamasa (jumladan `overview` va `events`), «Hammasi
joyida» chiqmaydi (3-bo‘lim).

SIEM uzilsa qurilmalar va alertlar ishlayveradi; aksincha ham. Collector oltinchi mustaqil manba: uning xatosi
faqat o‘z blokida ko‘rinadi.

## 10. Sinovlar

Barchasi `apps/web` ichida, faqat sintetik ma’lumot bilan.

| Buyruq | Nimani tekshiradi | Talab |
| --- | --- | --- |
| `npm run lint` | ESLint | — |
| `npm run typecheck` | TypeScript | — |
| `npm run test:unit` | jumladan `scripts/monitoring-overview.test.mjs` (S02–S07, S09 model qismi) | — |
| `npm run build` | Next build | — |
| `node --test scripts/origin.test.mjs` | origin tekshiruvi | — |
| `npm run test:smoke` | umumiy smoke | lokal test xizmatlari, `SMOKE_PASSWORD` |
| `npm run test:browser` | `browser.mjs`, `experience.mjs` (kengaytirilgan) va `monitoring-center.mjs` | lokal brauzer (`BROWSER_BIN`) |
| `node --test scripts/monitoring-smoke.mjs` | haqiqiy API: jadval, alert, tashkilot izolyatsiyasi | lokal test xizmatlari |
| `node --test scripts/security-smoke.mjs` | haqiqiy API: 401/403, izolyatsiya | lokal test xizmatlari |

CI runs the monitoring browser suite in the web job after the local Next build. The separate
Compose job builds the app inside Docker, so its general browser command can report these
mock-based cases as skipped on the host. Check the dedicated web step for their results.

`scripts/monitoring-center.mjs` (S01, S02, S03–S10 UI qismi) `scripts/monitoring-mock-api.mjs` dagi sintetik
API bilan ishlaydi (A, B va bo‘sh E tashkilotlari, o‘ylab topilgan tokenlar). Ikki usul:

1. `npm run build` dan keyin: test `next start` ni o‘zi `MONITORING_WEB_PORT` (standart 3217) da,
   `SENTINEL_API_URL` ni mockka qaratib ishga tushiradi.
2. `MONITORING_WEB_URL` va `MONITORING_MOCK_PORT`: `SENTINEL_API_URL=http://127.0.0.1:<port>` bilan o‘zingiz
   ishga tushirgan web server. `MONITORING_WEB_URL` faqat loopback manzil bo‘lishi mumkin (`127.0.0.1`,
   `localhost`, `[::1]`); boshqa manzil — xato.

Har ikki usulda ham birinchi testdan oldin `confirmSyntheticApi()` web server aynan shu sintetik mockka
ulanganini tekshiradi. Tasdiqlanmasa testlar to‘xtaydi: yozish amallari (jadvalni saqlash, alertni qabul
qilish, collector) haqiqiy API ga hech qachon yuborilmaydi.

Testlar faqat lokal shart yo‘q bo‘lganda sababi bilan `skipped` bo‘ladi: build ham, `MONITORING_WEB_URL` ham
yo‘q, `next` o‘rnatilmagan yoki lokal brauzer fayli yo‘q. Ishga tushirishdagi boshqa har qanday xato (mock
portni ocholmadi, web server javob bermadi, brauzer ishga tushmadi, `MONITORING_MOCK_PORT` berilmagan) —
`skipped` emas, xato (exit code ≠ 0).

Sintetik ma’lumot bitta manbadan: mock `/siem/summary` ning kesimi va `timeline` ini o‘sha tashkilotning
`/siem/events` qatorlaridan va muammo vaqtlaridan hisoblaydi (`countsOf`, `timelineOf`), shuning uchun ular
ajralib keta olmaydi. A tashkilotida 12 ta signal bor (9 tasi kritik yoki yuqori), ular 24 soat bo‘ylab
tarqalgan (oxirgi soat, ~3, ~10 va ~24 soat avval).

Sinov natijalari `report.json` da saqlanadi.

- **S04** — fokus haqiqatan panel ichidagi elementda (`document.body` qabul qilinmaydi), Tab aylanishi;
  ochiq alert holati o‘zgarganda va ro‘yxatdan chiqqanda panel, audit va yozish tugmasi.
- **S06** — har soat ustuni va jadval qatori hodisalardan hisoblangan qiymatga teng; sana ko‘rinadi; birinchi
  va oxirgi ustun yorlig‘i farq qiladi; afsona, jadval va KPI yig‘indilari teng.
- **S07** — bitta ochiq sahifada A admin → B viewer (qidiruv, filtr, yorliq, bildirishnomalar menyusi ham
  tozalanadi); A ning kechikkan javobi bilan B ning audit javobi bir vaqtda; 403 dan keyin bildirishnomalar
  menyusi va server qayta chizgandan keyin collector formasi yo‘qligi.
- **S09** — sog‘lom ma’lumot ustida har bir manbaning alohida uzilishi va rad etilishi (yashil chiqmasligi);
  birinchi yuklanishdagi xato, rad etish va eskirish — uch alohida xabar; yaroqsiz elementlar; yangilanish
  paytida bitta manbaning 401 i (panel, filtr, tahrir saqlanadi) va `/monitoring` ning yolg‘iz 401 i;
  collector qisman / to‘liq / rollar ajralgan holatlar va yozish so‘rovi ketmasligi; audit xatolari (401, 403,
  500, buzilgan JSON, bo‘sh javob, 5 soniyadan uzun kechikish) so‘rovlar soni va qolgan bloklar bilan; har
  manba uchun 5 soniyadan uzun kechikish va har manbaga aynan bitta so‘rov.

Skrinshotlar `artifacts/monitoring/screenshots/` ga (yoki `MONITORING_ARTIFACT_DIR`) yoziladi: `overview.png`
1366×768, `details.png` 1920×1080, `mobile.png` 320×900, `mobile-details.png` 390×844, `tablet.png` 768×1024,
`partial-error.png` 1366×768. Natijalar `artifacts/monitoring/report.json` da qayd etiladi.
Sinov rasmlari mahalliy kompyuterda saqlanadi va Git’ga kiritilmaydi.
Hisobotdagi SHA-256 qiymatlari rasmlarni solishtirish uchun berilgan. Rasmlarni qayta
yaratish uchun yuqoridagi sintetik brauzer sinovini ishga tushiring.

## Cheklovlar

- Sessiya belgisi (`scope`) tokenga bog‘langan: o‘sha foydalanuvchi qayta kirsa ham sahifa holati noldan
  boshlanadi (ehtiyotkor tomonga xato). Bitta token ichida tashkilot almashishi mumkin emas.
- Sessiya almashganda React holati va DOM tozalanadi. Sahifa birinchi ochilganda HTML ichida kelgan server
  ma’lumoti (ko‘rinmaydigan RSC `<script>` bloklari) esa hujjat qayta yuklanguncha brauzer xotirasida qoladi;
  bu o‘sha brauzer avval qonuniy olgan ma’lumot.
- Rol tekshiruvi `/monitoring` va `/collector` javoblariga tayanadi. Jadval yo‘q bo‘lsa `schedule: null`
  bo‘lishi kerak. Aks holda `enabled` mantiqiy qiymat va oraliq 5–3600 soniya bo‘lishi shart.
- Bildirishnomalar menyusi rad etish haqida faqat Monitoring sahifasi ochiq bo‘lganda darhol xabar topadi.
  Boshqa sahifalarda u avvalgidek keyingi server chizilishida yangilanadi.
- Qoralamalar faqat xotirada turadi. Sahifa to‘liq qayta ochilganda ular saqlanmaydi.
- Bekor qilingan yangilanish so‘rovi brauzerda uziladi, lekin server tomonda boshlangan o‘qish so‘rovlari
  o‘z timeoutigacha davom etishi mumkin (faqat GET).
- «N ta yangi signal» uchun ko‘rilgan kalitlar ro‘yxati sahifa ochiq turgan davrda o‘sib boradi (har noyob
  signal uchun bitta qisqa satr); u faqat xotirada va sahifa qayta chizilganda bo‘shaydi.
- S09 «aynan bitta so‘rov» ni mock API ga kelgan so‘rovlar bo‘yicha sanaydi. Agar Next havolalarni oldindan
  yuklashi (prefetch) qo‘shimcha so‘rov yuborsa, sinov xato qaytaradi.
- `output: "standalone"` sozlamasida `next start` ogohlantirish beradi. Agar u ishga tushmasa, 2-usuldan foydalaning.
- Jadval va collector holati birga yangilanadi. O‘zgarmagan forma yangi sozlamani oladi. Tahrirlash vaqtida
  boshqa oynadan o‘zgarish kelsa, saqlash bloklanadi va foydalanuvchi joriy qiymatlarni qayta yuklashi mumkin.
  Server yozishdan oldin qiymatlarni qayta solishtiradi. API atomar shartli yozishni qo‘llamaydi. Ikki so‘rov
  shu so‘nggi solishtirish bilan yozish orasida bir vaqtda kelsa, oxirgi yozuv saqlanadi.
- Server filtrlari, sahifalash, guruhlash, mas’ul va SLA keyingi bosqichga (yagona alertlar markazi) tegishli.
- Kontrast sinovi asosiy matn elementlarini fon rangi bo‘yicha o‘lchaydi; gradientli fonlar taxminan hisoblanadi.
