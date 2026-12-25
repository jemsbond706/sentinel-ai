# Ochiq kodli loyihalar bilan integratsiya

**Tekshirilgan:** litsenziya ustuni har bir loyihaning GitHub’dagi litsenziya faylidan 2026-12-25 kuni o‘qildi.
**Tekshirilmagan:** API, autentifikatsiya va resurs ustunlari umumiy bilimga asoslangan. Loyihaning hozirgi faolligi va versiya mosligi tekshirilmadi. Ulashdan oldin rasmiy hujjatga qarang.

Hech bir loyihaning kodi Nazar’ga ko‘chirilmadi. Ulanish faqat API, webhook va eksport fayllari orqali, shuning uchun GPL va AGPL dasturlar alohida xizmat bo‘lib qoladi. “Kodni qo‘shish mumkinmi” ustuni yuridik maslahat emas.

| Loyiha | Vazifasi | API | Kirish | Format | Nazar bilan ulash | Litsenziya | Kodni qo‘shish mumkinmi | Resurs | Holat |
|---|---|---|---|---|---|---|---|---|---|
| [wazuh/wazuh](https://github.com/wazuh/wazuh) | SIEM, EDR | REST, indexer (OpenSearch) | JWT, basic | JSON | Webhook: `wazuh-alerts` plugini. Indexer: Ulanishlar | GPL-2.0; engine AGPL-3.0 | Yo‘q | Og‘ir | Plugin bor |
| [OISF/suricata](https://github.com/OISF/suricata) | IDS/IPS | EVE JSON, unix socket | — | JSON | `suricata-eve` plugini | GPL-2.0 | Yo‘q | O‘rta | Plugin bor |
| [zeek/zeek](https://github.com/zeek/zeek) | NDR | Log fayllar | — | JSON, TSV | `zeek-notice` plugini | BSD-3-Clause | Ha | O‘rta | Plugin bor |
| [OpenCTI-Platform/opencti](https://github.com/OpenCTI-Platform/opencti) | Threat intelligence | GraphQL, TAXII | Bearer | STIX 2.1 | `taxii` yoki `stix` plugini | Community: Apache-2.0; Enterprise: alohida | Faqat CE | Og‘ir | Plugin bor |
| [MISP/MISP](https://github.com/MISP/MISP) | Threat intelligence | REST | API kalit | JSON, STIX | `misp` plugini | AGPL-3.0 | Yo‘q | O‘rta | Plugin bor |
| [Velocidex/velociraptor](https://github.com/Velocidex/velociraptor) | Forensics, DFIR | gRPC API | mTLS | JSON | Natija fayli Dalillar markaziga | AGPL-3.0 | Yo‘q | O‘rta | Fayl orqali |
| [SigmaHQ/sigma](https://github.com/SigmaHQ/sigma) | Aniqlash qoidalari | — | — | YAML | Aniqlash qoidalari sahifasi | Spetsifikatsiya: public domain; qoidalar: DRL 1.1 | Muallifni ko‘rsatib | — | Qo‘llanadi (qism) |
| [SigmaHQ/pySigma](https://github.com/SigmaHQ/pySigma) | Sigma konvertori | Python | — | YAML | Ishlatilmadi: o‘z tekshirgichimiz | LGPL-2.1 | Kutubxona sifatida | — | O‘rniga `sigma.py` |
| [VirusTotal/yara](https://github.com/VirusTotal/yara) | Fayl namunasi | C, Python | — | YARA | Fayl tahliliga keyin | BSD-3-Clause | Ha | Yengil | Yo‘q |
| [Shuffle/Shuffle](https://github.com/Shuffle/Shuffle) | SOAR | REST | API kalit | JSON | Chiquvchi webhook kerak | AGPL-3.0 | Yo‘q | Og‘ir | Yo‘q |
| [arkime/arkime](https://github.com/arkime/arkime) | Paket arxivi | REST | Digest | JSON | Tergovdan havola | Apache-2.0 | Ha | Og‘ir | Yo‘q |
| [falcosecurity/falco](https://github.com/falcosecurity/falco) | Konteyner xavfsizligi | http_output | — | JSON | `falco` plugini | Apache-2.0 | Ha | Yengil | Plugin bor |
| [keephq/keep](https://github.com/keephq/keep) | Alertlarni birlashtirish | REST | API kalit | JSON | O‘xshash, almashtirilmaydi | MIT; `ee/` alohida | `ee/` dan tashqari | O‘rta | Kerak emas |
| [dfir-iris/iris-web](https://github.com/dfir-iris/iris-web) | Case management | REST | Bearer | JSON | Case eksporti | LGPL-3.0 | Yo‘q | O‘rta | Yo‘q |
| [osquery/osquery](https://github.com/osquery/osquery) | Endpoint inventari | TLS plugin, loglar | — | JSON | JSON natija uchun o‘z plugini | Apache-2.0 yoki GPL-2.0 | Ha (Apache) | Yengil | Yo‘q |
| [DefectDojo/django-DefectDojo](https://github.com/DefectDojo/django-DefectDojo) | Topilmalar | REST v2 | Token | JSON | `defectdojo` plugini | BSD-3-Clause | Ha | O‘rta | Plugin bor |
| [mitre-attack/attack-navigator](https://github.com/mitre-attack/attack-navigator) | ATT&CK vizuali | Layer JSON | — | JSON | Purple matritsasi o‘zimizniki | Apache-2.0 | Ha | — | Kerak emas |
| [mitre-attack/attack-stix-data](https://github.com/mitre-attack/attack-stix-data) | ATT&CK ma’lumoti | Fayl | — | STIX 2.1 | Bilim bazasi yuklovchisi | MITRE litsenziyasi (tijoratga ruxsat, atributsiya shart) | Ha | — | Qo‘llanadi |
| [DependencyTrack/dependency-track](https://github.com/DependencyTrack/dependency-track) | SBOM zaifliklari | REST | X-Api-Key | JSON | `dependency-track` plugini | Apache-2.0 | Ha | O‘rta | Plugin bor |
| [CycloneDX/specification](https://github.com/CycloneDX/specification) | SBOM standarti | — | — | JSON, XML | Dependency-Track orqali | Apache-2.0 | Ha | — | Bilvosita |
| [OpenSCAP/openscap](https://github.com/OpenSCAP/openscap) | Konfiguratsiya auditi | CLI | — | XCCDF, ARF | Natija fayli importi | LGPL-2.1 | Yo‘q | Yengil | Yo‘q |
| [ComplianceAsCode/content](https://github.com/ComplianceAsCode/content) | SCAP profillari | — | — | XCCDF | OpenSCAP bilan | BSD-3-Clause | Ha | — | Yo‘q |
| [OWASP/threat-dragon](https://github.com/OWASP/threat-dragon) | Tahdid modeli | REST | OAuth | JSON | — | Apache-2.0 | Ha | Yengil | Yo‘q |
| [OTRF/Security-Datasets](https://github.com/OTRF/Security-Datasets) | Sinov loglari | Fayl | — | JSON | Qoida namunasi sifatida qo‘lda | MIT | Ha | — | Qo‘lda |
| [vulnerability-lookup/vulnerability-lookup](https://github.com/vulnerability-lookup/vulnerability-lookup) | CVE qidiruvi | REST | — | JSON | NVD va KEV ishlatiladi | AGPL-3.0 | Yo‘q | O‘rta | Kerak emas |
| [grafana/grafana](https://github.com/grafana/grafana) | Vizualizatsiya | REST, webhook | Token | JSON | `grafana-alerts` plugini, Ulanishlar | AGPL-3.0 | Yo‘q | O‘rta | Plugin bor |
| [elastic/kibana](https://github.com/elastic/kibana) | Vizualizatsiya | REST | API kalit | JSON | Elasticsearch: Ulanishlar | AGPL-3.0 / SSPL / Elastic 2.0; x-pack: Elastic 2.0 | Yo‘q | Og‘ir | Elasticsearch drayveri |
| [apache/superset](https://github.com/apache/superset) | BI | REST | JWT | JSON | — | Apache-2.0 | Ha | Og‘ir | Kerak emas |
| [zabbix/zabbix](https://github.com/zabbix/zabbix) | Monitoring | JSON-RPC | Token | JSON | Ulanishlar | AGPL-3.0 | Yo‘q | O‘rta | Drayver bor |
| [prometheus/prometheus](https://github.com/prometheus/prometheus) | Metrikalar | HTTP API | Basic, bearer | JSON | `PROMETHEUS_URL`, Ulanishlar | Apache-2.0 | Ha | Yengil | Haqiqiy serverda sinalgan |
| [netdata/netdata](https://github.com/netdata/netdata) | Host monitoringi | REST, Prometheus eksporti | Bearer | JSON | Prometheus orqali | GPL-3.0 | Yo‘q | Yengil | Bilvosita |
| [openobserve/openobserve](https://github.com/openobserve/openobserve) | Log, trace | REST, OTLP | Basic | JSON | REST ulanish | AGPL-3.0 | Yo‘q | O‘rta | Yo‘q |
| [netbox-community/netbox](https://github.com/netbox-community/netbox) | CMDB, IPAM | REST | Token | JSON | `netbox` plugini | Apache-2.0 | Ha | O‘rta | Plugin bor (soxta serverda sinalgan) |
| [librenms/librenms](https://github.com/librenms/librenms) | Tarmoq monitoringi | REST | X-Auth-Token | JSON | `librenms` plugini | GPL-3.0 | Yo‘q | O‘rta | Plugin bor |

Xavfsizlik talabi hammasiga bir xil: faqat o‘qish huquqli hisob, TLS tekshiruvi yoqilgan, manzil `DATASOURCE_ALLOWED_CIDRS` ichida, kalit shifrlangan holda.
