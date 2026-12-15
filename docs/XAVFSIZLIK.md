# Xavfsizlik markazi: Blue team, Red team, AI va tahdidlar xaritasi (Sprint 6)

## Modullar xaritasi

| Bo‘lim | Sahifa | Nima qiladi |
| --- | --- | --- |
| Tahdidlar xaritasi | `/map` | Firewall loglaridagi trafikni dunyo xaritasi yoki globusda jonli ko‘rsatadi: bloklangan (qizil), tahdid (sariq), ruxsat (yashil). Eng faol mamlakatlar va jonli lenta. Taqdimot uchun aniq belgilangan **Demo rejimi** bor. |
| Blue team · SOC | `/soc` | Aniqlash qoidalari, hodisalar (incident) va ularning holati, dalillar, tarix, IOC ro‘yxati, AI tushuntirishi. |
| Red team · Hujum yuzasi | `/attack-surface` | O‘z qurilmalaringizni tashqi hujumchi nigohi bilan xavfsiz tekshirish, aniqlashni sinash (purple team) va MITRE ATT&CK qamrovi. |
| AI tahlil | `/ai` | AI rejimi (o‘chiq / o‘rnatilgan / lokal LLM), holat bo‘yicha savol-javob, statistik anomaliya qoidalari, ofis koordinatalari. |

## Blue team: aniqlash qoidalari

Collector har 15 soniyada har bir tashkilot uchun qoidalarni ishga tushiradi. Bir xil manba bo‘yicha takroriy hodisalar bitta ochiq incident’da yig‘iladi. Yopilgan incident eski loglar bilan qayta ochilmaydi.

| Qoida | MITRE | Standart chegara |
| --- | --- | --- |
| Ko‘p marta muvaffaqiyatsiz kirish | T1110 | 5 ta / 300 s, bir manbadan |
| Port skanerlash / bloklangan ulanishlar | T1046 | 20 ta / 120 s |
| IPS / antivirus tahdidi | T1190 | 1 ta / 600 s |
| Xavfli indikator (IOC) bilan aloqa | T1071 | 1 ta / 3600 s — kritik |
| Konfiguratsiya o‘zgarishi | T1562 | 1 ta / 600 s |
| Kritik darajadagi log (severity ≤ 2) | — | 1 ta / 600 s |
| Log hajmida anomaliya (AI) | — | z-score ≥ 4 |
| Bloklangan trafikda keskin o‘sish (AI) | T1595 | z-score ≥ 4 |
| Kechikishda anomaliya (AI) | — | z-score ≥ 4 va +20 ms |

Chegaralar va oynalar SOC sahifasida tashkilot bo‘yicha sozlanadi.

## Red team: faqat xavfsiz tekshiruvlar

“Hujum yuzasini tekshirish” faqat **ruxsat etilgan tarmoqlardagi, real monitoringdagi o‘z qurilmalaringizga**:

- belgilangan boshqaruv va baza portlariga TCP ulanish (Telnet, FTP, RDP, SMB, VNC, Winbox, RouterOS API, HTTP, MySQL, MSSQL, PostgreSQL, Redis, MongoDB, Elasticsearch, Docker API);
- 443/8443 dagi TLS sertifikatini o‘qish (muddati, o‘zi imzolaganmi);
- SSH greeting bannerini o‘qish (SSH-1);
- SNMP v2c ishlatilishi va log yubormaydigan qurilmalar.

Parol tanlash, ekspluatatsiya, payload yuborish yoki ruxsatsiz tarmoqni skanerlash **yo‘q** va qo‘shilmaydi. Har bir kamchilik uchun tuzatish tavsiyasi va MITRE texnikasi ko‘rsatiladi. Xavfni “qabul qilish” mumkin; keyingi tekshiruvda yo‘qolgan kamchilik “tuzatilgan” bo‘ladi.

**Aniqlashni tekshirish (purple team):** tashkilot pipeline’iga `simulated=true` deb belgilangan sintetik log/trafik yoziladi (TEST-NET manzillari, tarmoqqa hech narsa yuborilmaydi) va qoidalar ularni ushlaganini darhol ko‘rsatadi. Simulyatsiya hodisalari xavfsizlik bahosini tushirmaydi va xaritada “simulyatsiya” deb ko‘rinadi.

## AI monitoring

- **O‘rnatilgan ekspert tahlili** (standart, oflayn): har bir qoida uchun “Nima bo‘ldi / Nega muhim / Tavsiya etilgan qadamlar / MITRE” — o‘zbek va ingliz tilida.
- **Lokal LLM (Ollama):** ixtiyoriy. Ma’lumot faqat xususiy tarmoqdagi Ollama’ga yuboriladi (ommaviy manzil rad etiladi). Model ishlamasa, o‘rnatilgan tahlil ko‘rsatiladi va sababi yoziladi.
  ```sh
  ollama pull qwen2.5:3b          # RTX 3060 6 GB uchun mos
  # .env:
  OLLAMA_URL=http://host.docker.internal:11434
  OLLAMA_MODEL=qwen2.5:3b
  ```
  So‘ng **AI tahlil** sahifasida rejimni “Lokal LLM” ga o‘tkazing.
- **Anomaliya aniqlash:** oxirgi 24 soatdagi odatiy daraja bilan solishtiradigan statistik model. LLM talab qilmaydi.

AI hech qachon qurilma sozlamasini o‘zgartirmaydi va buyruq bajarmaydi — faqat tavsiya beradi.

## Tahdidlar xaritasi

1. GeoIP bazasini yuklang (bepul, internetga so‘rov yubormasdan ishlaydi):
   ```sh
   ./scripts/download-geoip.sh     # DB-IP City Lite, CC BY 4.0 → data/geoip/geoip.mmdb
   ```
   MaxMind GeoLite2-City.mmdb ham mos keladi — faylni shu nom bilan qo‘ying.
2. **AI tahlil → Ofis joylashuvi**da koordinatalarni kiriting (standart: Toshkent 41.31, 69.28). Ichki (xususiy) IP’lar shu nuqtaga bog‘lanadi.
3. Firewall’dan syslog yo‘naltiring (Qurilma ulash → 5). FortiGate, Palo Alto, Check Point (syslog/CEF), Cisco ASA va MikroTik firewall loglaridan manba/manzil/harakat ajratiladi.

“Demo rejimini ko‘rsatish” tugmasi taqdimotlar uchun tasodifiy sintetik chiziqlarni chizadi va ekranda doim “Demo rejimi” deb yoziladi — haqiqiy ma’lumot sifatida ko‘rsatilmaydi.

## Keyingi qadamlar

- Telegram/e-mail bildirishnomalari (kritik incident va qurilma o‘chganda).
- Sigma qoidalarini import qilish, korrelyatsiya (masalan, brute force → muvaffaqiyatli kirish).
- Wazuh agent alertlarini qabul qilish (endpoint blue team).
- Incident’dan Telegram orqali tasdiqlangan avtomatik bloklash (SOAR, faqat inson tasdig‘i bilan).
- NetFlow/IPFIX orqali to‘liq trafik xaritasi.
