# Integratsiyalar holati

## Integratsiyalar markazi

19 ta ichki plugin. Har birining o‘z namunasi bor va u `test_intelligence_rules.py` da tekshiriladi.

| Tekshirilgani | Pluginlar |
|---|---|
| To‘liq yo‘l: HTTP orqali qabul qilish yoki o‘qish, saqlash, takrorni aniqlash | `wazuh-alerts`, `netbox` (sinov serveri), `stix`, `csv-assets` |
| Faqat namunada | `suricata-eve`, `zeek-notice`, `falco`, `grafana-alerts`, `cef`, `leef`, `otlp-logs`, `mqtt-bridge`, `xml-events`, `librenms`, `proxmox-vm`, `taxii`, `misp`, `defectdojo`, `dependency-track` |

**Hech bir plugin haqiqiy tashqi mahsulotga ulab sinalmagan**: bu muhitda ularning serveri va kaliti yo‘q. Faqat PostgreSQL, MariaDB, Redis va Prometheus haqiqiy serverda sinalgan (`DATA_SOURCES.md`).

## Protokollar

| Protokol | Holat |
|---|---|
| REST, Webhook, JSON, NDJSON, CSV, XML, CEF, LEEF, STIX 2.1 | Bor |
| TAXII 2.1 | Bor, bitta sahifa (1000 obyekt), haqiqiy serverda sinalmagan |
| Syslog (UDP, TCP) | Avvaldan bor, sinalgan |
| Prometheus | Bor, sinalgan |
| OpenTelemetry | Faqat loglar, JSON kodlash |
| SNMP | Faqat qurilma haqidagi asosiy ma’lumot (collector orqali), trafik yo‘q |
| MQTT | To‘g‘ridan-to‘g‘ri emas: broker HTTP’ga uzatishi kerak |
| NetFlow, IPFIX, sFlow | **Yo‘q** |

## Ulanish holatlari

Holat haqiqiy natijadan chiqadi. Ma’lumot kelmagan ulanish “Sozlanmagan yoki ma’lumot kelmagan” bo‘lib turadi, “Ulangan” demaydi. Xato bo‘lsa, keyingi urinish 1, 2, 4 … 60 daqiqadan keyin. Webhook limiti: daqiqada 300 so‘rov, bittasi 1 MB va 5000 yozuvgacha.
