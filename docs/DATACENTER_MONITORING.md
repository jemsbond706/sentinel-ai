# Data Center monitoringi

Joyi: System Monitoring › Data Center. Kod: `datacenter.py`, `dc_protocols.py`, `043_datacenter.sql`, `apps/web/app/intel/datacenter.tsx`.

**Faqat o‘qish.** Nazar UPS, generator, konditsioner, yong‘in tizimi yoki boshqa qurilmaga buyruq yubormaydi: kodda yozish funksiyasi yo‘q.

## Nima ko‘rinadi

| Bo‘lim | Mazmuni |
|---|---|
| Zal | Rack, UPS, generator va sovutgichlar 3D’da. WebGL bo‘lmasa yoki xohlansa, 2D |
| Elektr ta’minoti | Kirish, UPS, batareya, qolgan vaqt, generator, ATS, PDU, kuchlanish, tok, chastota, quvvat |
| Sovutish, Muhit | Konditsionerlar, harorat, namlik, suv, tutun, yong‘in, eshik |
| Server uskunasi | IPMI, Redfish: quvvat bloki, disk, kirish harorati |
| Prognoz | Batareya, yuklama, joy va quvvat tugash vaqti; kafolat va sertifikat sanalari |
| Manbalar | Har bir ulanish holati va xatolari |

Har bir o‘lchovda manba, birlik, xona, rack, qurilma va vaqt bor.

## Ulanish

| Protokol | Sinov |
|---|---|
| SNMPv3 (UPS-MIB, RFC 1628) | Haqiqiy `snmpd` serveri, sintetik qiymatlar |
| NUT (`upsd`) | Haqiqiy `upsd` va `dummy-ups`, sintetik qiymatlar |
| Modbus TCP | `pymodbus` simulyatori |
| Redfish, REST, Prometheus, Zabbix, InfluxDB | Sinov ichidagi HTTP javoblar |
| Webhook | Nazar API |

**Haqiqiy UPS, generator, PDU yoki konditsionerda hali sinalmagan: REAL DEVICE VERIFICATION REQUIRED.** Prometheus, Zabbix va InfluxDB drayverlari umumiy Ulanishlar bo‘limida haqiqiy serverlarda sinalgan, data markaz o‘lchovlari bilan emas.

Tartibi:

1. `.env` dagi `DATASOURCE_ALLOWED_CIDRS` ga qurilma tarmog‘ini yozing. Bo‘lmasa Nazar ulanmaydi.
2. Sozlash bo‘limida xona, rack va uskunani kiriting.
3. Manbalar bo‘limida ulanish yarating va “Tekshirish”ni bosing. Parollar shifrlab saqlanadi va qaytarib ko‘rsatilmaydi.
4. Uskunaga o‘lchovlarni biriktiring. Tayyor profillar: UPS (RFC 1628), NUT, Redfish server, Zabbix IPMI.

## Holatlar farqi

- Ulanish: ulanmagan, sintetik sinov, ulanish tasdiqlandi, ma’lumot kelmoqda, eskirgan, xato. Muvaffaqiyatli ulanish hali ma’lumot kelayotganini bildirmaydi.
- O‘lchov: nol qiymat, kelmagan va eskirgan alohida. Eskirgan qiymat xulosada ishonchni pasaytiradi.

- O‘lchov vaqti manbaning o‘zidan olinadi (Zabbix `lastclock`, InfluxDB `_time`, Prometheus `timestamp()`). So‘ralgan vaqt alohida saqlanadi. InfluxDB so‘rovida `_time` ustuni qolishi kerak.
- Simulyatorni manba sozlamasida “sintetik” deb belgilang. Uning o‘lchovi, alarmi va prognozi real hisobga qo‘shilmaydi.

## Hisoblar

- PUE = butun bino quvvati / IT quvvati. Ikkalasi ham yangi bo‘lmasa, hisoblanmaydi.
- Elektr va sovutish mavjudligi: ma’lumot kam bo‘lsa, “O‘lchov hali kam”.
- Prognoz: eski ma’lumotda sinaladi. “O‘zgarmaydi” degan taxmindan yaxshi chiqmasa, sana berilmaydi.

## QA changelog: 047 migratsiyasi, 2026-12-26

- Oldingi Zabbix va InfluxDB o‘lchovlari bilan ochilgan alarm ham `unknown` sifatida tasniflanadi; uning dalili va alert guruhi real KPIga qo‘shilmaydi.
- 047 qoralama migratsiyasi avval ishlagan bo‘lsa, ochilish vaqtidagi ishonchsiz tarixiy o‘lchov (`received_at IS NULL`) hali saqlangan alarm tuzatiladi. Bog‘liq alert a’zosi va guruhi ham tuzatiladi. Yangi tasdiqlangan production o‘lchovlari o‘zgarmaydi; boshqa tashkilot yozuviga tegmaydi.
- Dalil muddati tugab, tarixiy o‘lchov o‘chirilgan bo‘lsa, avvalgi alarmni avtomatik qayta tasniflash uchun asos yetarli emas. Avval eksport qilingan hisobot va tarixiy tergov versiyalari qayta yozilmaydi.
- Regressiya: `tests.test_origin_live.Origin.test_legacy_origin_migration_keeps_untrusted_alarms_out_of_production` (046 shaklidagi vaqtinchalik sintetik jadvallar, oldingi 047 qoralamasi, ikki qayta ishga tushirish, Zabbix/InfluxDB/SNMP/simulyator va alohida tashkilot nazoratlari).
- Mahalliy QA: SQLite'da DML mantiqi (PostgreSQL'ga xos sintaksis moslashtirilgan) eski xatoni takrorladi va tuzatish testidan o‘tdi. PostgreSQL regressiyasi va to‘liq CI alohida tasdiqlanishi kerak; haqiqiy qurilma sinovi bajarilmadi.
