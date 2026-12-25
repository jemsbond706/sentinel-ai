# Ma’lumot manbalari

`NAZAR_SECRET_KEY` (kamida 32 belgi) bo‘lmasa, parol saqlanmaydi. `DATASOURCE_ALLOWED_CIDRS` bo‘sh bo‘lsa, tashqi ulanish umuman ochilmaydi. Parollar AES-256-GCM bilan shifrlanadi va brauzerga qaytarilmaydi. So‘rovlar faqat o‘qish uchun.

| Manba | Haqiqiy serverda sinovdan o‘tdi |
|---|---|
| PostgreSQL 16 | Ha: ulanish, so‘rov, yozishni rad etish |
| MariaDB 10.11 (MySQL drayveri ham shu) | Ha: ulanish, so‘rov, yozishni rad etish, noto‘g‘ri parol |
| Redis 7 | Ha: faqat ulanish va versiya |
| Prometheus 2.53 | Ha: ulanish, so‘rov, node_exporter panellari |
| ClickHouse, VictoriaMetrics, InfluxDB, Zabbix, LibreNMS, Grafana, Elasticsearch, OpenSearch, Loki, Graylog, Wazuh indexer, REST | **Yo‘q**: kod yozilgan, haqiqiy serverda sinalmagan |

GPU va konteyner panellari DCGM hamda cAdvisor metrikalarining nomlari bilan, sinov qiymatlarida tekshirildi. Haqiqiy GPU serverida sinalmagan.

Prometheus: `PROMETHEUS_URL` va `PROMETHEUS_ORGS` ga tashkilot nomini yozing. Exporter yo‘q bo‘lsa, panel “Ulanmagan” deydi, nol ko‘rsatmaydi.
