# Ma’lumot manbalari

`NAZAR_SECRET_KEY` (kamida 32 belgi) bo‘lmasa, parol saqlanmaydi. `DATASOURCE_ALLOWED_CIDRS` bo‘sh bo‘lsa, tashqi ulanish umuman ochilmaydi. Parollar AES-256-GCM bilan shifrlanadi va brauzerga qaytarilmaydi. So‘rovlar faqat o‘qish uchun.

GitHub Actions’ning “Integrations” ishi har o‘zgarishda haqiqiy serverlarni ko‘taradi, sintetik qatorlar bilan to‘ldiradi va o‘chiradi (`scripts/ci/real-servers.sh`, `test_drivers_real.py`).

| Manba | Haqiqiy serverda (2026-12-25) | Tekshirilgani |
|---|---|---|
| PostgreSQL 16, MySQL 8.4, MariaDB 11.4, ClickHouse 24.8 | O‘tdi | Ulanish, so‘rov, jadvallar, noto‘g‘ri parol, yozish va fayl funksiyalarini rad etish, uzun va sekin so‘rov |
| MongoDB 7.0 | O‘tdi | Shu bilan birga TLS, JavaScript operatorlarini rad etish. Faqat `find` |
| Elasticsearch 8.15, OpenSearch 2.17, Prometheus 3.5, VictoriaMetrics 1.106 | O‘tdi | Ulanish, so‘rov, ro‘yxat |
| Redis 7.4, InfluxDB 2.7, Zabbix 7.0, Grafana 11.3, Loki 3.2, Graylog 6.1, REST | O‘tdi | Faqat ulanish, versiya, noto‘g‘ri kalit |
| LibreNMS, Wazuh indexer | **Sinalmagan** | Kod yozilgan |

PostgreSQL va MongoDB’da sertifikat tekshiruvi (begona CA rad etilishi) ham sinaldi. Alohida, faqat o‘qiy oladigan hisob oching:

```sql
CREATE ROLE nazar_reader LOGIN PASSWORD '...' NOSUPERUSER;
GRANT SELECT ON jadval TO nazar_reader;
```

GPU va konteyner panellari DCGM hamda cAdvisor metrikalarining nomlari bilan, sinov qiymatlarida tekshirildi. Haqiqiy GPU serverida sinalmagan.

Prometheus: `PROMETHEUS_URL` va `PROMETHEUS_ORGS` ga tashkilot nomini yozing. Exporter yo‘q bo‘lsa, panel “Ulanmagan” deydi, nol ko‘rsatmaydi.
