# Rollar va ruxsatlar matritsasi

`apps/api/sentinel_api/permissions.py` dan olingan. Ro‘yxatda yo‘q amal rad etiladi. Yo‘nalishlar roldan kelib chiqadi, administrator har bir foydalanuvchi uchun ularni yana toraytirishi mumkin.

| Rol | Rejim | Boshlang‘ich dashboard | Yo‘nalishlar | O‘zgartira oladigan modullar |
|---|---|---|---|---|
| `org_admin` | expert | `tpl:executive` | system, blue, red, ai | ai, ai_defense, alerts, approvals, assets, audit, automation, collectors, dashboards, datacenter, datasources, discover, iam, incidents, knowledge, logs, monitoring, overview, redteam, reports, settings, siem, topology, vulnerabilities |
| `director` | easy | `tpl:executive` | system, blue, red, ai | ai, approvals |
| `deputy_director` | easy | `tpl:executive` | system, blue, red, ai | ai, approvals |
| `ciso` | professional | `tpl:executive` | system, blue, red, ai | ai, approvals, dashboards, redteam |
| `soc_manager` | professional | `tpl:soc-overview` | system, blue, red, ai | ai, alerts, approvals, automation, dashboards, incidents, monitoring |
| `shift_supervisor` | professional | `tpl:soc-overview` | system, blue, ai | ai, alerts, automation, incidents, monitoring |
| `monitoring_operator` | professional | `tpl:infrastructure` | system, blue, ai | ai, alerts, incidents, monitoring |
| `soc_l1` | professional | `tpl:soc-overview` | system, blue, ai | ai, alerts, incidents, monitoring |
| `soc_l2` | professional | `tpl:soc-overview` | system, blue, red, ai | ai, alerts, incidents, monitoring, siem |
| `soc_l3` | expert | `tpl:attack-analytics` | system, blue, red, ai | ai, ai_defense, alerts, automation, dashboards, incidents, logs, monitoring, siem |
| `blue_team` | expert | `tpl:attack-analytics` | system, blue, red, ai | ai, alerts, automation, dashboards, incidents, logs, monitoring, siem |
| `red_team` | expert | `tpl:risk-findings` | red, ai | ai, redteam, vulnerabilities |
| `network_admin` | professional | `tpl:network` | system, blue, ai | ai, alerts, assets, collectors, dashboards, incidents, logs, monitoring, topology |
| `system_admin` | professional | `tpl:infrastructure` | system, blue, red, ai | ai, alerts, assets, collectors, dashboards, incidents, monitoring, vulnerabilities |
| `datacenter_engineer` | professional | `tpl:infrastructure` | system, blue, ai | ai, alerts, assets, dashboards, datacenter, incidents, monitoring, topology |
| `database_admin` | professional | `tpl:infrastructure` | system, ai | ai, dashboards, datasources |
| `incident_responder` | expert | `tpl:incidents` | system, blue, red, ai | ai, alerts, automation, incidents, monitoring, siem |
| `forensics` | expert | `tpl:log-analytics` | blue, ai | ai, incidents, logs, siem |
| `threat_intel` | expert | `tpl:attack-analytics` | blue, red, ai | ai, dashboards |
| `vuln_manager` | professional | `tpl:risk-findings` | red, ai | ai, vulnerabilities |
| `auditor` | professional | `tpl:risk-findings` | system, blue, red, ai | yo‘q (faqat o‘qish) |
| `ai_admin` | expert | `tpl:platform-health` | ai | ai, ai_defense, knowledge |
| `report_manager` | professional | `tpl:executive` | blue, red | dashboards, reports |
| `viewer` | professional | `tpl:executive` | system, blue, red, ai | ai, siem |
| `guest` | easy | `tpl:executive` | — | yo‘q (faqat o‘qish) |

## Modul va amallar

Modullar: `overview`, `dashboards`, `discover`, `assets`, `topology`, `monitoring`, `collectors`, `siem`, `logs`, `incidents`, `vulnerabilities`, `redteam`, `knowledge`, `ai`, `ai_defense`, `automation`, `datasources`, `reports`, `settings`, `iam`, `audit`, `approvals`, `datacenter`, `alerts`.

Amallar: `view`, `search`, `create`, `edit`, `delete`, `export`, `import`, `share`, `assign`, `acknowledge`, `resolve`, `approve`, `execute`, `configure`, `manage`, `sensitive`.

## Yo‘nalish yopilganda

| Yo‘nalish | API’da yopiladigan modullar |
|---|---|
| system | monitoring, topology, collectors, datacenter |
| blue | siem, incidents, automation |
| red | redteam, vulnerabilities |
| ai | ai, ai_defense |

## Yangi ikki modul (2026-12)

- `datacenter`: faqat System Monitoring. Ko‘rish huquqi monitoringni ko‘ra oladigan texnik rollarga berildi, o‘zgartirish faqat `org_admin` va yangi `datacenter_engineer` rolida.
- `alerts`: alohida berilmaydi, `monitoring` va `siem` huquqidan hisoblanadi. Guruh ichida foydalanuvchi faqat o‘zi ocha oladigan modul signallarini ko‘radi, qolganlari soni bilan ko‘rsatiladi.
- Mavjud rollarning eski modullardagi huquqlari o‘zgarmadi.
- Filialga biriktirilgan xodim `datacenter` va `alerts` ni faqat o‘z filiali doirasida ko‘radi. Sozlash va bir necha filialga tegishli guruhni o‘zgartirish bosh ofisda qoladi.
