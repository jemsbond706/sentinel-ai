# Real qurilmalarni ulash qo‘llanmasi (Sprint 5)

Bu qo‘llanma Sentinel AI’ni Windows + WSL2 + Docker Desktop’da ishga tushirib, haqiqiy router, kommutator, firewall va serverlarni monitoringga ulashni bosqichma-bosqich tushuntiradi.

## 0. Umumiy sxema

```
  ┌───────────── Sizning LAN ─────────────┐
  │ MikroTik  Cisco  FortiGate  Linux ... │
  └───▲───────────────────────────────┬───┘
      │ ICMP / TCP / SNMP (161)        │ syslog (UDP/TCP 514)
      │                                ▼
  ┌───┴──────────── Docker Compose (kompyuteringiz) ─────────────┐
  │ collector ── tekshiruvlar va discovery (port ochmaydi)       │
  │ syslog    ── 514 → 5514, faqat “Syslog” yoqilgan qurilmalar  │
  │ api ── web (127.0.0.1:3000)    postgres, redis (ichki tarmoq) │
  └──────────────────────────────────────────────────────────────┘
```

- **collector** faqat siz ruxsat bergan tarmoqlardagi manzillarga murojaat qiladi. Boshqaruv porti yo‘q, Linux capability’lari olib tashlangan, ping uchun imtiyozsiz ICMP socket ishlatiladi.
- **syslog** faqat inventarda “Syslog” yoqilgan qurilmalardan xabar qabul qiladi. Noma’lum manbalar tashlab yuboriladi va hisoblanadi.
- SNMP parollari bazada `SENTINEL_SECRET_KEY` bilan shifrlanadi va API orqali qaytarilmaydi.

## 1. Ishga tushirish

WSL2 Ubuntu terminalida, repozitoriy ildizida:

```sh
./scripts/setup-env.sh          # .env yaratadi, parol va shifrlash kalitini generatsiya qiladi
docker compose --env-file .env -f infra/docker/compose.yaml up --build --wait
docker compose --env-file .env -f infra/docker/compose.yaml exec api \
  python -m sentinel_api.accounts create-user admin
docker compose --env-file .env -f infra/docker/compose.yaml exec api \
  python -m sentinel_api.accounts assign-membership ofis admin admin
```

Brauzerda http://127.0.0.1:3000 ni oching va kiring. Bosh sahifada “Ulanish bosqichlari” ro‘yxati paydo bo‘ladi.

> `.env` faylini Git’ga qo‘shmang. `SENTINEL_SECRET_KEY` yo‘qolsa, saqlangan SNMP profillarini qayta yaratish kerak bo‘ladi.

## 2. Tarmoq diapazonini ruxsat etish

**Qurilma ulash → 1. Ruxsat etilgan tarmoqlar**. Masalan `192.168.88.0/24` (MikroTik standart tarmog‘i) yoki `192.168.1.0/24`.

Qoidalar:
- Eng katta diapazon `/16`. Bitta skan esa ko‘pi bilan `/22` (1024 manzil).
- `127.0.0.0/8`, `169.254.0.0/16`, multicast va rezerv diapazonlar har doim taqiqlangan.
- Ommaviy (internet) IP’lar standart holatda o‘chiq. Faqat o‘zingizga tegishli bo‘lsa `.env` da `LIVE_ALLOW_PUBLIC_NETWORKS=true` qiling.
- Tarmoq o‘chirilsa, undagi qurilmalarning real monitoringi avtomatik o‘chadi. Har bir o‘zgarish auditga yoziladi.

## 3. SNMP profil

**Qurilma ulash → 2. SNMP profillari**. Imkon qadar **SNMPv3 authPriv** ishlating. Qurilmadagi sozlama bilan profil bir xil bo‘lishi shart:

| Qurilma | Auth | Privacy |
| --- | --- | --- |
| MikroTik RouterOS | SHA | AES-128 |
| Cisco IOS | SHA | AES-128 |
| FortiGate | SHA-256 | AES-128 |
| Palo Alto | SHA-256 | AES-128 |
| Check Point Gaia | SHA-256 | AES-128 |
| Linux net-snmp | SHA-256 | AES-128 |

Har bir qurilma uchun tayyor buyruqlar “Qurilma ulash” sahifasining 5-bo‘limida (MikroTik, Cisco, FortiGate, Palo Alto, Check Point, Linux, Windows, Huawei/Juniper).

## 4. Discovery va import

**3. Tarmoqni skanerlash**: diapazon, TCP portlar (masalan `22, 80, 443, 8291, 3389`) va SNMP profilni tanlang. Collector javob bergan manzillarni ko‘rsatadi: SNMP tizim nomi, ishlab chiqaruvchi (sysObjectID va sysDescr bo‘yicha), ochiq portlar, kechikish. Keraklilarini belgilab **import** qiling — ular avtomatik real monitoringga qo‘shiladi.

Qurilmani qo‘lda ham qo‘shish mumkin: **Qurilmalar → Qurilma qo‘shish**, so‘ng qurilmani tanlab **Real tekshiruvlar** bo‘limida sozlang.

## 5. Kuzatuv jadvali

**Monitoring → Kuzatuv jadvali**: yoqing va oraliqni tanlang (5–3600 soniya, odatda 60). Har bir tekshiruvda:
- qurilma **javob bermasa** (ICMP, TCP yoki SNMP’dan hech biri o‘tmasa) ogohlantirish ochiladi;
- javob qaytsa ogohlantirish avtomatik yopiladi;
- SNMP’dan nom, uptime va ishlab chiqaruvchi yangilanadi.

**Hozir tekshirish** tugmasi jadvalni kutmasdan bitta tekshiruvni navbatga qo‘yadi.

## 6. Syslog

1. `.env` da `SYSLOG_BIND=0.0.0.0` qiling va stekni qayta ishga tushiring.
2. Windows Firewall’da portni oching (PowerShell, administrator):
   ```powershell
   New-NetFirewallRule -DisplayName "Sentinel syslog UDP" -Direction Inbound -Protocol UDP -LocalPort 514 -Action Allow
   New-NetFirewallRule -DisplayName "Sentinel syslog TCP" -Direction Inbound -Protocol TCP -LocalPort 514 -Action Allow
   ```
3. Qurilmada syslog serverini kompyuteringizning LAN IP manziliga yo‘naltiring (`ipconfig` → IPv4 Address).
4. Inventarda qurilmani tanlab **“Bu qurilmadan syslog qabul qilish”** ni yoqing.
5. **Loglar** sahifasida xabarlarni ko‘ring: muhimlik, ishlab chiqaruvchi va matn bo‘yicha filtr bor. FortiGate, Palo Alto, Check Point (syslog va CEF), Cisco, MikroTik va Linux formatlari maydonlarga ajratiladi.

**Docker Desktop haqida muhim:** Windows’da paketlar konteynerga NAT orqali keladi va manba IP almashib ketadi. Shuning uchun `SYSLOG_MATCH_HOSTNAME=true` (standart) qurilmani syslog xabaridagi **hostname** bo‘yicha topadi. Qurilmaning syslog hostname’i inventardagi nom, SNMP sysName yoki IP manzil bilan mos bo‘lishi kerak. Bir xil nom bir nechta qurilmada bo‘lsa, xabar tashlab yuboriladi (xavfsizlik uchun). Linux serverda Docker ishlatilsa, manba IP to‘g‘ri keladi.

Loglar `SYSLOG_RETENTION_DAYS` (standart 30) kundan keyin o‘chiriladi. Bitta manbadan soniyasiga 500 tadan ortiq xabar cheklanadi (`SYSLOG_MAX_RATE`).

## 7. Muammolarni hal qilish

| Belgi | Sabab va yechim |
| --- | --- |
| Collector “Aloqa yo‘q” | `docker compose ... logs collector`. Odatda DB paroli yoki `SENTINEL_SECRET_KEY` muammosi. |
| Ping o‘tmaydi, lekin qurilma ishlayapti | Qurilma ICMP’ni bloklagan bo‘lishi mumkin. TCP port (masalan 443 yoki 8291) qo‘shing. |
| SNMP `auth` xatosi | Profil parametrlari (foydalanuvchi, SHA/SHA-256, AES, parollar) qurilma bilan mos emas. |
| SNMP `timeout` | Qurilmada SNMP yoqilmagan, ACL Sentinel IP’sini bloklayapti, yoki v2c community xato. |
| Loglar kelmaydi | `SYSLOG_BIND=0.0.0.0`, firewall qoidasi, qurilmada “Syslog” yoqilganmi? Bosh sahifadagi “Syslog qabul qilgich” kartasida ✗ (noma’lum manba) soni o‘sayotgan bo‘lsa, hostname mos kelmayapti. |
| Sinov xabari | `logger -n <IP> -P 514 -d "Sentinel test"` (WSL/Linux) |

## 8. Xavfsizlik eslatmalari

- Faqat o‘zingizga tegishli yoki yozma ruxsat olingan tarmoqlarni skanerlang.
- SNMP uchun faqat o‘qish (read-only) huquqli foydalanuvchi yarating va ACL bilan Sentinel IP’sigagina ruxsat bering.
- Syslog UDP shifrlanmaydi va soxtalashtirilishi mumkin; uni ishonchli LAN ichida ishlating.
- Viewer roli tarmoq, profil va loglarni ko‘radi, lekin o‘zgartira olmaydi. Discovery va sozlamalar faqat admin uchun.
