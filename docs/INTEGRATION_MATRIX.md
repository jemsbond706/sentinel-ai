# Integratsiyalar holati

Loyihalarning umumiy ro‘yxati va API ustunlari: `OPEN_SOURCE_INTEGRATION_MATRIX.md`. Bu yerda 2026-12 da qo‘shilganlari. Litsenziyalar har loyihaning o‘z faylidan 2026-12-25 kuni o‘qildi. Hech bir loyihaning kodi ko‘chirilmadi: faqat formati o‘qiladi.

**Holat:** *Format* — namuna fayl bilan sinalgan, tizimning o‘zi bilan emas. *Haqiqiy server* — shu dasturning o‘zi ishga tushirilib sinalgan.

## Blue Team: hodisa qabul qilish

| Manba | Plugin | Litsenziya | Holat |
|---|---|---|---|
| OCSF (har qanday OCSF yuboruvchi) | `ocsf-detection` | Apache-2.0 | Format |
| CrowdSec | `crowdsec` | MIT | Format |
| osquery | `osquery-results` | Apache-2.0 / GPL-2.0 | Format |
| Elastic Security (ECS) | `ecs-alerts` | — | Format |
| AWS GuardDuty | `guardduty` | Pullik xizmat, Nazar uni chaqirmaydi | Format |
| OpenCanary | `opencanary` | BSD-3-Clause | Format |
| Graylog | `graylog-events` | SSPL-1.0 | Format |
| Splunk webhook | `splunk-webhook` | Tijorat | Format |
| Microsoft Defender/Sentinel | `microsoft-alerts` | Tijorat | Format |

Jami plugin: 28. Hammasida yoqish, o‘chirish, tekshirish, oxirgi sinxronlash, xatolar tarixi, qayta urinish, so‘rov chegarasi va vaqt chegarasi bor (`PLUGIN_SDK.md`).

## Red Team: baholash hisobotini import qilish

Red Team › Pentest › ish › “Hisobotni import qilish”. Ruxsatnoma amal qilayotgan va doiradagi aktiv bo‘lishi shart. Nazar skanerni ishga tushirmaydi.

| Format | Litsenziya | Holat |
|---|---|---|
| SARIF 2.1, OWASP ZAP | — / Apache-2.0 | Format |
| Nuclei | MIT | Format |
| Trivy, Grype | Apache-2.0 | Format |
| kube-bench | Apache-2.0 | Format |
| OCSF (Prowler va boshqalar) | Apache-2.0 | Format |
| Nessus | Tijorat | Format |
| OpenVAS / Greenbone | GPL-2.0 | Format |

XML’da DOCTYPE va ENTITY rad etiladi, fayl 5 MB gacha.

## Standartlar va almashish

| Loyiha | Nima olindi | Holat |
|---|---|---|
| OWASP Top 10:2025, API 2023, LLM 2026, Mobile 2024 | Nomlar (CC BY-SA 4.0) | 10 tadan toifa, test bor |
| OWASP ASVS 5.0.0 | 345 talab raqami va bo‘limi | Matni manbada o‘qiladi |
| NIST CSF 2.0 | 22 toifa | — |
| CIS Controls 8.1, ISO 27001:2022 | Faqat raqamlar | Matn mualliflik huquqi sabab olinmadi |
| MITRE ATT&CK STIX | Bilim bazasi yuklovchisi, versiyalar farqi, eskirgan ID belgisi | Test bor |
| ATT&CK Navigator | Layer JSON eksporti | Faqat sinovdan o‘tgan qoidalar kiradi. Navigator dasturida ochib ko‘rilmagan |
| D3FEND, CWE, CVE, CVSS, SAMM | Manba havolasi va versiyasi | Alohida nazorat jadvali yo‘q |
| OCSF eksport | Anonimlashtirilgan tergov kartasi | Format |
| DFIR-IRIS | Anonimlashtirilgan ish kartasi | **Tayyor emas**: IRIS serverida moslik sinalmagan. Avtomatik jo‘natish yo‘q |
| pySigma (LGPL-2.1) | Ishlatilmadi | O‘zimizning `sigma.py` qoidani o‘qiydi va qo‘llab-quvvatlanmagan operatorni ochiq aytadi. pySigma bilan solishtirma test yozilmadi |
| Timesketch (Apache-2.0) | Ulanmadi | Nazar’da tergov vaqt chizig‘i bor |
| OpenTelemetry Collector contrib (Apache-2.0) | `otlp-logs` plugini | Format |
| kurogai/100-redteam-projects | Faqat 100 mavzu nomi, o‘quv ro‘yxati | Litsenziyasi yo‘q, kodi olinmadi, hujum vositasi qo‘shilmadi |

## Data Center

SNMPv3, Modbus TCP, Redfish, NUT (GPL-2.0+, faqat protokoli o‘qiladi), Prometheus, Zabbix, InfluxDB, REST, webhook. Sinov holati: `DATACENTER_MONITORING.md`.

## Interfeys kutubxonasi

`three` 0.188.0 (MIT) — 3D ko‘rinish. 3D ochilgandagina yuklanadi.

## Purple Team Labs (oflayn, sintetik)

Batafsil: [PURPLE_TEAM_LABS.md](PURPLE_TEAM_LABS.md).

| Manba yoki vosita | Modul | Holat |
| --- | --- | --- |
| Suricata EVE (alert, flow, dns, http, tls) | `telemetry.py` | Sintetik sinovdan o'tgan |
| Wazuh alerts.json | `telemetry.py` | Sintetik sinovdan o'tgan |
| auditd (SYSCALL, EXECVE, PATH, CWD, PROCTITLE) | `telemetry.py` | Sintetik sinovdan o'tgan |
| Sysmon (1, 3, 11, 13) | `telemetry.py` | Sintetik sinovdan o'tgan |
| Wazuh XML va Suricata qoidalari | `rule_formats.py` | Haqiqiy tekshiruv kerak (oflayn qism-to'plam) |
| Sigma → Splunk/Elastic/OpenSearch | sigma-cli | Kutilmoqda (aylantirilmagan deb ko'rsatiladi) |
| Nmap XML, Caldera, Metasploit hisobotlari | `lab_imports.py` | Sintetik sinovdan o'tgan, faqat import |
| Jonli Wazuh API, jonli Suricata boshqaruvi | — | Mavjud emas (ataylab) |
