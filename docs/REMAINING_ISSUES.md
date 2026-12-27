# Qolgan ishlar va xavflar (RC1)

## Egasining qarori kerak

| Pri | Ish |
|---|---|
| P0 | Lokal kompyuterda GitHub’ga yuborilmagan ish bor-yo‘qligini tekshirish |
| P1 | `main` himoyasi: `bash scripts/ci/protect-main.sh` ko‘rsatadi, `--apply` yoqadi. Hozir `main` himoyalanmagan |
| P1 | PR #89 ni ko‘rib, `main` ga qo‘shish; keyin #67–#70 va RC’ga kirgan PR’larni yopish |
| P2 | Litsenziya tanlash (repo ochiq, litsenziyasi yo‘q) |

## Texnik

| Pri | Ish | Holat |
|---|---|---|
| P1 | Mustaqil pentest | NOT STARTED |
| P1 | Ikkinchi server. Bitta serverda High Availability **yo‘q**: server to‘xtasa, monitoring ham to‘xtaydi | NOT STARTED |
| P2 | Ixtiyoriy SQL bajara olgan hujumchi `nazar.org` ni o‘zi o‘zgartira oladi: RLS xato so‘rovdan himoya qiladi, to‘liq buzilgan API’dan emas | Ma’lum chegara |
| P2 | Bazadagi audit jadvallarini egasi (`migrate`) o‘zgartira oladi. Tashqi nusxa (WORM yoki boshqa server) kerak | NOT STARTED |
| P2 | Docker image’lar digest bilan qotirilmagan, release imzosi yo‘q | NOT STARTED |
| P2 | SAML/OIDC, WebAuthn | NOT STARTED |
| P2 | Syslog’dan kelgan xom xabarlar maskalanmaydi: ular dalil sifatida o‘zgarishsiz saqlanadi | Ma’lum chegara |
| P3 | `pillow` CVE-2026-137940: tuzatilgan versiya chiqishi bilan yangilash | BLOCKED |

## Tekshirilmagan

- FortiGate, Palo Alto, Cisco, MikroTik, Sophos, Huawei, Juniper, Lenovo, VMware, Proxmox: haqiqiy qurilma yo‘q. Bir qismi uchun ulanish kodi ham yo‘q (`CAPABILITY_MATRIX.md`).
- LLDP/CDP, VLAN, VPN, SNMP orqali interfeys trafigi: ishlab chiqilmagan yoki faqat simulyatsiya.
- Haqiqiy UPS, generator, PDU, konditsioner, Redfish server, CCTV, SAN.
- LibreNMS va Wazuh indexer drayverlari haqiqiy serverda.
- 24–72 soatlik uzluksiz ishlash, disk to‘lishi, sertifikat tugashi, internet uzilishi.
- Windows/WSL2’da o‘rnatish, eski versiyadan yangilash va rollback’ning to‘liq mashqi.
- Firefox, Safari, ekran o‘quvchi dasturlar.
