"""The catalogue of the AI Agent Command Center: 92 functional agents and the connectors they stand on.

An agent here is a contract (what it reads, what it answers, which rights its reader needs), not a process and not a
model. `implementation` says how far the code behind it really is:

  PLANNED          only this entry exists; it never runs and is never shown as working
  IMPLEMENTED      a handler in agent_handlers.py reads stored records and answers
  CONTRACT_TESTED  its judgement is also proven on fixtures (tests/test_agent_handlers.py)
  LIVE_VERIFIED    proven against a real source of the owner; nothing is yet, and only a person may set it

The ids are permanent. tests/test_agent_registry.py holds the counts (30/15/12/12/11/12) and every rule of this file.
"""

from __future__ import annotations

import re

VERSION = "1.1.0"
POLICY_VERSION = "2026-12-30"
# C: governance, risk and compliance over the attached SOCs. A group of agents inside the command center, not a
# sixth direction.
GROUPS = {"B": "blue", "S": "system", "R": "red", "A": "ai", "G": "command", "C": "grc"}
EXPECTED = {"blue": 30, "system": 15, "red": 12, "ai": 12, "command": 11, "grc": 12}
IMPLEMENTATION = ("PLANNED", "IMPLEMENTED", "CONTRACT_TESTED", "LIVE_VERIFIED")
HEALTH = ("READY", "DEGRADED", "OFFLINE", "NOT_CONFIGURED", "DISABLED")
KINDS = ("rules", "sql", "statistical", "connector", "hybrid", "llm")
TASK_STATES = ("QUEUED", "RUNNING", "WAITING_INPUT", "WAITING_APPROVAL", "RETRYING", "SUCCEEDED", "FAILED", "TIMED_OUT", "CANCELED", "SKIPPED", "BLOCKED")  # fmt: skip
CONNECTOR_STATES = (
    "NOT_CONFIGURED",
    "CONNECTED",
    "DEGRADED",
    "OFFLINE",
    "AUTH_FAILED",
    "UNSUPPORTED",
)

# key -> (name, category, priority, adapter, page in Nazar where it is set up, how it was proven)
# adapter "built": agent_connectors.py reads its real state from stored records. "planned": no adapter, so it can never
# be shown as connected.
CONNECTORS: dict[str, tuple[str, str, str, str, str | None, str]] = {
    "syslog": ("Syslog RFC 3164/5424, CEF, LEEF, JSON", "logs", "P0", "built", "/syslog", "contract_tested"),
    "firewall_events": ("NGFW events over syslog (FortiGate, Palo Alto, Sophos)", "ngfw", "P0", "built", "/siem", "contract_tested"),
    "monitoring": ("Reachability checks of registered devices", "monitoring", "P0", "built", "/monitoring", "contract_tested"),
    "collector_agent": ("Nazar collector agent inside the network", "monitoring", "P0", "built", "/collectors", "contract_tested"),
    "datacenter": ("Data centre sources: SNMP, Modbus, NUT, Redfish, Zabbix, InfluxDB (read only)", "datacenter", "P0", "built", "/datacenter", "contract_tested"),
    "data_sources": ("Outside databases and monitoring systems (PostgreSQL, MySQL, MongoDB, Elastic, Prometheus)", "data", "P0", "built", "/connections", "contract_tested"),
    "threat_feeds": ("CISA KEV, FIRST EPSS and public blocklists", "threat_intel", "P0", "built", "/integrations", "contract_tested"),
    "ai_gateway": ("Local model endpoint behind the AI Firewall", "ai", "P0", "built", "/ai-models", "contract_tested"),
    "ai_firewall": ("AI Firewall events", "ai", "P0", "built", "/ai-shield", "contract_tested"),
    "telegram": ("Telegram notifications (opt-in)", "notify", "P0", "built", "/settings", "contract_tested"),
    "mail": ("Alert mail (opt-in)", "notify", "P0", "built", "/settings", "contract_tested"),
    "plugin:wazuh-alerts": ("Wazuh alerts", "edr", "P0", "built", "/engine", "contract_tested"),
    "plugin:suricata-eve": ("Suricata EVE JSON", "ndr", "P0", "built", "/engine", "contract_tested"),
    "plugin:zeek-notice": ("Zeek notice log", "ndr", "P0", "built", "/engine", "contract_tested"),
    "plugin:osquery-results": ("osquery results", "edr", "P0", "built", "/engine", "contract_tested"),
    "plugin:misp": ("MISP", "threat_intel", "P0", "built", "/engine", "contract_tested"),
    "plugin:taxii": ("STIX 2.1 over TAXII 2.1", "threat_intel", "P0", "built", "/engine", "contract_tested"),
    "plugin:netbox": ("NetBox", "inventory", "P0", "built", "/engine", "contract_tested"),
    "plugin:librenms": ("LibreNMS", "monitoring", "P0", "built", "/engine", "contract_tested"),
    "plugin:grafana-alerts": ("Grafana alerts", "monitoring", "P0", "built", "/engine", "contract_tested"),
    "plugin:otlp-logs": ("OpenTelemetry logs (OTLP)", "logs", "P0", "built", "/engine", "contract_tested"),
    "plugin:ocsf-detection": ("OCSF detection findings", "logs", "P0", "built", "/engine", "contract_tested"),
    "plugin:falco": ("Falco runtime events", "cloud", "P1", "built", "/engine", "contract_tested"),
    "plugin:guardduty": ("AWS GuardDuty findings", "cloud", "P1", "built", "/engine", "contract_tested"),
    "plugin:microsoft-alerts": ("Microsoft security alerts", "edr", "P1", "built", "/engine", "contract_tested"),
    "plugin:splunk-webhook": ("Splunk alert webhook", "siem", "P1", "built", "/engine", "contract_tested"),
    "plugin:defectdojo": ("DefectDojo findings", "vulnerability", "P1", "built", "/engine", "contract_tested"),
    "plugin:dependency-track": ("Dependency-Track (SBOM findings)", "vulnerability", "P1", "built", "/engine", "contract_tested"),
    # Not an outside system: the results of Nazar's own assessment engine (grc.py). CONNECTED only while passes keep ending.
    "control_assessment": ("Control assessment results (Nazar's own read-only engine)", "grc", "P0", "built", "/command/compliance", "contract_tested"),
    "plugin:proxmox-vm": ("Proxmox virtual machines", "virtualization", "P1", "built", "/engine", "contract_tested"),
    "fortigate_rest": ("FortiGate REST API, read only (interfaces, routes, VPN, policy metadata)", "ngfw", "P0", "planned", None, "none"),
    "fortigate_control": ("FortiGate change adapter (off by default, approval only)", "ngfw", "P0", "planned", None, "none"),
    "panos_api": ("Palo Alto PAN-OS / Panorama API", "ngfw", "P0", "planned", None, "none"),
    "sophos_api": ("Sophos Firewall API", "ngfw", "P0", "planned", None, "none"),
    "netflow": ("NetFlow / IPFIX / sFlow", "ndr", "P0", "planned", None, "none"),
    "windows_events": ("Windows Event Forwarding and Sysmon", "edr", "P0", "planned", None, "none"),
    "identity_events": ("AD / LDAP / SSO sign-in events", "identity", "P0", "planned", None, "none"),
    "prometheus": ("Prometheus node metrics for agents", "monitoring", "P0", "planned", None, "none"),
    "zabbix": ("Zabbix 7.2 API", "monitoring", "P0", "planned", None, "none"),
    "vcenter": ("VMware ESXi / vCenter, read only", "virtualization", "P0", "planned", None, "none"),
    "san_array": ("Storage and SAN (Lenovo DB610S, array API)", "storage", "P0", "planned", None, "none"),
    "backup_jobs": ("Backup job and restore reports", "backup", "P0", "planned", None, "none"),
    "opencti": ("OpenCTI", "threat_intel", "P0", "planned", None, "none"),
    "github_readonly": ("GitHub read-only (checks, SARIF)", "code", "P0", "planned", None, "none"),
    "mail_security": ("Mail security gateway metadata", "mail", "P1", "planned", None, "none"),
    "waf_logs": ("WAF / reverse proxy / API gateway logs", "web", "P1", "planned", None, "none"),
    "dlp_gateway": ("DLP gateway", "data", "P1", "planned", None, "none"),
    "ot_passive": ("Passive OT / SCADA monitoring", "ot", "P1", "planned", None, "none"),
    "sandbox": ("Isolated malware sandbox reports", "malware", "P1", "planned", None, "none"),
    "velociraptor": ("Velociraptor approved collections", "forensics", "P1", "planned", None, "none"),
    "cctv_onvif": ("CCTV / NVR health over ONVIF", "datacenter", "P1", "planned", None, "none"),
    "iac_scan": ("IaC and container configuration scanners", "code", "P1", "planned", None, "none"),
    "passive_dns": ("Certificate and DNS metadata of owned domains", "exposure", "P1", "planned", None, "none"),
    "cloud_siem": ("Sentinel, QRadar, Elastic Security, Cortex, CrowdStrike and other P1 platforms", "siem", "P1", "planned", None, "none"),
    "ticketing": ("ServiceNow / Jira / TheHive / DFIR-IRIS", "case", "P1", "planned", None, "none"),
    "voice": ("Local speech-to-text and text-to-speech", "ai", "P1", "planned", None, "none"),
    "external_llm": ("External model provider (explicit policy only)", "ai", "P1", "planned", None, "none"),
}  # fmt: skip

P = "PLANNED"
T = "CONTRACT_TESTED"

# id | name | kind | implementation | modules the reader needs | connectors | minutes between scheduled runs | uz | ru | en
# | reads -> answers | the existing Nazar module a planned agent will wrap
_ROWS = [
    # ---- A. Blue Team / SOC ----
    ("B01", "SOC Watch Officer", "sql", T, "siem", "firewall_events syslog", 15, "Hujum hodisalari oqimini kuzatadi: jiddiylik bo‘yicha sonlar, cho‘qqi soat va ma’lumot yangiligi.", "Следит за потоком событий атак: число по важности, пиковый час и свежесть данных.", "Watches the stream of attack events: counts by severity, the peak hour and how fresh the data is.", "security_events -> watch log, alert statistics", ""),
    ("B02", "Alert Triage", "rules", T, "alerts", "firewall_events monitoring datacenter", 15, "Ochiq alert guruhlarini ball, egasi va muddat bo‘yicha navbatga qo‘yadi.", "Ставит открытые группы оповещений в очередь по баллу, владельцу и сроку.", "Queues open alert groups by score, owner and deadline.", "alert_groups -> priority queue with reasons", ""),
    ("B03", "Log Normalization & Quality", "sql", T, "logs", "syslog", 30, "Syslog manbalari sifatini o‘lchaydi: qabul, tashlab yuborilgan, rad etilgan va jim manbalar.", "Измеряет качество источников syslog: принято, отброшено, отказано и молчащие источники.", "Measures syslog source quality: received, dropped, refused and silent sources.", "syslog_sources, syslog_messages -> ingest quality, lag, formats", ""),
    ("B04", "SIEM Correlation", "rules", P, "siem", "firewall_events", None, "Me’yorlashgan hodisalarni incident guruhlariga bog‘laydi.", "Связывает нормализованные события в группы инцидентов.", "Correlates normalized events into incident groups.", "security_events -> incident groups, rule hits", "autopilot.correlate, sigma.py"),
    ("B05", "Network Threat Defense", "hybrid", P, "siem", "netflow plugin:zeek-notice plugin:suricata-eve", None, "Zeek/Suricata/NetFlow asosida shubhali seanslar va lateral harakat belgilarini topadi.", "Находит подозрительные сеансы и признаки бокового перемещения по Zeek/Suricata/NetFlow.", "Finds anomalous sessions and lateral-movement indicators from Zeek/Suricata/NetFlow.", "flow and NSM events -> anomalous sessions", "engine.py plugins"),
    ("B06", "NGFW & IPS Analysis", "sql", T, "siem", "firewall_events", 30, "NGFW/IPS hodisalarini toifa, amal, imzo va manba manzil bo‘yicha tahlil qiladi.", "Разбирает события NGFW/IPS по категории, действию, сигнатуре и адресу источника.", "Breaks NGFW/IPS events down by category, action, signature and source address.", "security_events -> categories, signatures, sources, not-blocked share", ""),
    ("B07", "Endpoint XDR Analysis", "hybrid", P, "siem", "plugin:wazuh-alerts plugin:osquery-results windows_events", None, "Endpoint telemetriyasidan shubhali jarayon va fayl xronologiyasini tuzadi.", "Строит хронологию подозрительных процессов и файлов по телеметрии конечных точек.", "Builds a timeline of suspicious processes and files from endpoint telemetry.", "EDR alerts -> endpoint timeline and risk", "engine.py plugins"),
    ("B08", "Identity & UEBA", "statistical", P, "siem", "identity_events", None, "Kirish hodisalaridan g‘ayrioddiy login va hisob xavfini aniqlaydi.", "Выявляет необычные входы и риск учётных записей по событиям аутентификации.", "Detects unusual sign-ins and account risk from authentication events.", "auth events -> identity timeline", ""),
    ("B09", "Email & Phishing Defense", "hybrid", P, "siem", "mail_security", None, "Pochta metama’lumotlari bo‘yicha fishingni baholaydi; xat matni tashqi AIga yuborilmaydi.", "Оценивает фишинг по метаданным почты; текст писем не уходит внешнему AI.", "Assesses phishing from mail metadata; mail content never goes to an outside AI.", "mail headers, URLs, hashes -> phishing assessment", "malware.py"),
    ("B10", "Web/API Defense", "rules", P, "siem", "waf_logs", None, "WAF va API gateway loglaridan in’ektsiya va suiiste’mol belgilarini topadi.", "Находит признаки инъекций и злоупотреблений в журналах WAF и API-шлюза.", "Finds injection and abuse signs in WAF and API gateway logs.", "WAF logs -> HTTP trace, rate-limit advice", ""),
    ("B11", "Cloud & Container Defense", "rules", P, "siem", "plugin:guardduty plugin:falco", None, "Bulut audit va konteyner runtime hodisalarini tahlil qiladi.", "Разбирает события аудита облака и среды выполнения контейнеров.", "Analyses cloud audit and container runtime events.", "cloud and Falco events -> IAM, drift and runtime findings", "engine.py plugins"),
    ("B12", "Data Loss & Exfiltration", "statistical", P, "siem", "netflow dlp_gateway", None, "Chiquvchi trafik bazaviy chizig‘idan og‘ishni topadi; shifrlangan mazmunni taxmin qilmaydi.", "Находит отклонения исходящего трафика от базовой линии; не гадает о зашифрованном содержимом.", "Finds egress deviations from the baseline; never guesses what encrypted content holds.", "egress flow, DLP -> transfer risk", ""),
    ("B13", "IoT/OT/SCADA Defense", "statistical", P, "siem", "ot_passive", None, "OT qurilmalarini faqat passiv kuzatadi; faol skan sukut bo‘yicha o‘chiq.", "Наблюдает устройства OT только пассивно; активное сканирование выключено.", "Watches OT devices passively only; active scanning is off by default.", "passive protocol data -> device baseline", ""),
    ("B14", "Threat Intelligence", "sql", T, "siem", "threat_feeds", 60, "TI manbalari yangiligini tekshiradi va hujum manzillarini bloklistlar bilan solishtiradi.", "Проверяет свежесть источников TI и сверяет адреса атакующих с блок-листами.", "Checks how fresh the intelligence feeds are and matches attacker addresses against blocklists.", "intel_feeds, intel_indicators, security_events -> freshness, matches with provenance", ""),
    ("B15", "Threat Hunting", "hybrid", P, "siem", "firewall_events syslog", None, "Ruxsatli loglarda takrorlanadigan qidiruv gipotezalarini bajaradi (faqat o‘qish).", "Выполняет воспроизводимые гипотезы поиска по разрешённым журналам (только чтение).", "Runs reproducible hunt hypotheses over permitted logs (read only).", "log search -> hypothesis, query and result", "discover.py, nql.py"),
    ("B16", "Incident Investigator", "hybrid", P, "incidents", "firewall_events", None, "Alert va dalillardan xronologiya va ildiz sabab gipotezasini tuzadi.", "Строит хронологию и гипотезу первопричины по оповещениям и доказательствам.", "Builds a chronology and a root-cause hypothesis from alerts and evidence.", "alerts, evidence -> investigation case", "investigate.py"),
    ("B17", "Attack Chain Builder", "rules", P, "siem", "firewall_events", None, "ATT&CK texnikalari grafini tuzadi; kuzatilgan va taxminiy bog‘lanishlar alohida.", "Строит граф техник ATT&CK; наблюдаемые и предполагаемые связи раздельно.", "Builds an ATT&CK technique graph; observed and hypothesized edges apart.", "correlated events -> technique graph", "defense.py"),
    ("B18", "Source & Attribution Analyst", "rules", P, "siem", "firewall_events threat_feeds", None, "Kuzatilgan IP, VPN/proxy belgisi va ishonch darajasini beradi; shaxsni dalilsiz da’vo qilmaydi.", "Даёт наблюдаемый IP, признак VPN/прокси и уверенность; не называет личность без доказательств.", "Gives the observed IP, VPN/proxy indicators and confidence; never names a person without proof.", "NAT, VPN, flow, TI -> observed source with alternatives", "threat_map.py, geoip.py"),
    ("B19", "Malware Triage Analyst", "hybrid", P, "siem", "sandbox", None, "Ruxsatli hash va statik metama’lumotdan oila gipotezasi va IOC chiqaradi; hech narsa ishga tushirilmaydi.", "Даёт гипотезу семейства и IOC по хэшу и статическим метаданным; ничего не запускается.", "Gives a family hypothesis and IOCs from hashes and static metadata; nothing is executed.", "hash, static metadata -> family hypothesis, IOC", "malware.py, file_intel.py"),
    ("B20", "Digital Forensics", "connector", P, "incidents", "velociraptor", None, "Tasdiqlangan dalillar: hash, saqlash zanjiri va vaqt bo‘yicha faktlar.", "Утверждённые доказательства: хэш, цепочка хранения и факты по времени.", "Approved evidence: hash, chain of custody and time-normalized facts.", "evidence collection -> custody log", "casework.py"),
    ("B21", "Incident Response Planner", "rules", P, "incidents", "firewall_events", None, "Cheklash, bartaraf etish va tiklash rejasini taklif qiladi; sukut bo‘yicha faqat taklif.", "Предлагает план сдерживания, устранения и восстановления; по умолчанию только предложение.", "Proposes a containment, eradication and recovery plan; a proposal by default.", "incident context -> response plan with owner and rollback", "playbooks.py"),
    ("B22", "SOAR Workflow Operator", "connector", P, "automation", "fortigate_control", None, "Tasdiqlangan playbookni approval token bilan bajaradi va natijani tekshiradi.", "Выполняет утверждённый плейбук с токеном одобрения и проверяет результат.", "Executes an approved playbook with an approval token and verifies the result.", "approved playbook -> tool results, postcheck, audit", "automation.py"),
    ("B23", "Containment Coordinator", "rules", P, "automation", "fortigate_control", None, "Cheklangan izolatsiya/blok rejasi va muddatini tuzadi; yozish faqat policy gate orqali.", "Составляет ограниченный план изоляции/блокировки со сроком; запись только через policy gate.", "Drafts a limited isolation/block plan with an expiry; writes only through the policy gate.", "incident, dependencies -> block plan with expiry", ""),
    ("B24", "Recovery & Lessons Learned", "rules", P, "incidents", "backup_jobs", None, "Tiklashni tekshiradi va incidentdan keyingi saboqlarni yig‘adi.", "Проверяет восстановление и собирает уроки после инцидента.", "Validates recovery and gathers post-incident lessons.", "backup and post-incident metrics -> restore validation, PIR", "casework.py"),
    ("B25", "Vulnerability Prioritization", "sql", T, "vulnerabilities", "threat_feeds", 60, "Ochiq zaifliklarni KEV, EPSS, jiddiylik va muddat bo‘yicha navbatga qo‘yadi.", "Ставит открытые уязвимости в очередь по KEV, EPSS, важности и сроку.", "Queues open vulnerabilities by KEV, EPSS, severity and deadline.", "vulnerabilities, kev, epss -> risk queue with reasons", ""),
    ("B26", "Detection Engineering", "hybrid", P, "siem", "firewall_events", None, "Nomzod qoidalar, sinov fixture va false-positive tahlilini tayyorlaydi; productionga faqat tasdiq bilan.", "Готовит кандидаты правил, тестовые образцы и разбор ложных срабатываний; в работу только после одобрения.", "Prepares candidate rules, test fixtures and false-positive analysis; production only after approval.", "rule inventory -> candidate detection with tests", "rule_center.py, detections.py"),
    ("B27", "Exposure & Inventory Risk", "rules", P, "assets", "plugin:netbox", None, "Noma’lum xizmat va egasiz aktivlarni topadi.", "Находит неизвестные сервисы и бесхозные активы.", "Finds unknown services and orphan assets.", "inventory -> exposure graph", "passport.py, coverage.py"),
    ("B28", "Security Configuration & Compliance", "rules", P, "redteam", "fortigate_rest", None, "Konfiguratsiyani faqat o‘qib, CIS bo‘yicha farqlarni ko‘rsatadi.", "Только читает конфигурацию и показывает расхождения с CIS.", "Reads configuration only and shows the gaps against CIS.", "config -> delta, control evidence", "control_audit.py"),
    ("B29", "SOC Case & Shift Handover", "sql", T, "incidents", "", 60, "Smena uchun ochiq incidentlar, egasiz ishlar va eskirgan yozuvlarni jamlaydi.", "Собирает для смены открытые инциденты, работы без владельца и устаревшие записи.", "Sums up open incidents, unowned work and stale cases for the shift.", "incidents -> shift summary, ownership, escalation", ""),
    ("B30", "DDoS & Availability Defense", "statistical", T, "siem monitoring", "firewall_events monitoring", 15, "DoS/flood hodisalarini oldingi 7 kun bazaviy chizig‘i bilan solishtiradi va erishib bo‘lmaydigan qurilmalarni ko‘rsatadi.", "Сравнивает события DoS/flood с базовой линией за 7 дней и показывает недоступные устройства.", "Compares DoS/flood events with the 7-day baseline and lists unreachable devices.", "security_events, monitoring_samples -> volumetric anomaly, service impact", ""),
    # ---- B. System Monitoring ----
    ("S01", "Asset Discovery & CMDB", "sql", T, "assets", "monitoring collector_agent", 60, "Inventar sifatini tekshiradi: takror manzillar, hech kuzatilmagan va simulyatsiya qurilmalar.", "Проверяет качество инвентаря: повторы адресов, ни разу не наблюдавшиеся и симулированные устройства.", "Checks inventory quality: duplicate addresses, never-observed and simulated devices.", "assets, monitoring_samples -> deduplicated inventory facts", ""),
    ("S02", "Network Topology & Dependencies", "connector", P, "topology", "collector_agent", None, "LLDP/ARP/FDB asosida topologiya va bog‘liqlik grafini tuzadi.", "Строит топологию и граф зависимостей по LLDP/ARP/FDB.", "Builds topology and the dependency graph from LLDP/ARP/FDB.", "switch and router facts -> topology with timestamps", "topology.py, twin.py"),
    ("S03", "Network Performance", "statistical", P, "monitoring", "netflow", None, "Yuklanish, xato va to‘yinish prognozini beradi.", "Даёт загрузку, ошибки и прогноз насыщения.", "Gives utilization, errors and a saturation forecast.", "SNMP and flow counters -> utilization, baseline", "forecast.py"),
    ("S04", "VPN & Link Health", "sql", T, "monitoring siem", "firewall_events", 15, "VPN tunnel va kanal holatini loglar bo‘yicha aniqlaydi; avtomatik qayta ishga tushirish yo‘q.", "Определяет состояние VPN-туннелей и каналов по журналам; автоматического перезапуска нет.", "Tells the state of VPN tunnels and links from the logs; there is no automatic restart.", "security_events (system) -> tunnel and link state with evidence", ""),
    ("S05", "Server OS Health", "connector", P, "monitoring", "prometheus", None, "CPU, RAM, disk va xizmat zaxirasini kuzatadi.", "Следит за CPU, RAM, диском и запасом сервисов.", "Watches CPU, RAM, disk and service headroom.", "node metrics -> headroom", "metrics.py"),
    ("S06", "Virtualization Monitoring", "connector", P, "monitoring", "vcenter plugin:proxmox-vm", None, "Host/VM/storage signallari va resurs tanqisligini ko‘rsatadi.", "Показывает сигналы хостов/ВМ/хранилищ и нехватку ресурсов.", "Shows host/VM/storage alarms and resource contention.", "hypervisor metrics -> alarms", ""),
    ("S07", "Storage & SAN Monitoring", "connector", P, "monitoring", "san_array", None, "Port, kechikish, disk va sig‘im xavfini kuzatadi.", "Следит за портами, задержкой, дисками и риском ёмкости.", "Watches port, latency, disk and capacity risk.", "array metrics -> path and capacity risk", ""),
    ("S08", "Database & Search Reliability", "connector", P, "datasources", "data_sources", None, "Ma’lumotlar bazasi va qidiruv klasterlari salomatligini kuzatadi.", "Следит за здоровьем баз данных и поисковых кластеров.", "Watches the health of databases and search clusters.", "database metrics -> health, lag, backup anomalies", "sources.py, drivers.py"),
    ("S09", "Application & API SRE", "statistical", P, "monitoring", "monitoring", None, "SLO, mavjudlik va kechikishni tasdiqlangan endpointlar bo‘yicha o‘lchaydi.", "Измеряет SLO, доступность и задержку по утверждённым адресам.", "Measures SLO, availability and latency of approved endpoints.", "probes and traces -> SLO, dependency errors", "monitoring.py"),
    ("S10", "Backup & Disaster Recovery", "connector", P, "monitoring", "backup_jobs", None, "Zaxira qamrovi va RPO/RTO xavfini ko‘rsatadi.", "Показывает покрытие резервных копий и риск RPO/RTO.", "Shows backup coverage and RPO/RTO risk.", "backup reports -> coverage, restore verification", "healing.py"),
    ("S11", "Data Center Power", "sql", T, "datacenter", "datacenter", 15, "UPS/PDU signallari: batareya, yuklama va tarmoq quvvati (faqat o‘qish).", "Сигналы ИБП/PDU: батарея, нагрузка и сетевое питание (только чтение).", "UPS/PDU alarms: battery, load and mains (read only).", "dc_alarms, dc_sources -> power alarms with origin", ""),
    ("S12", "Environmental & Cooling", "sql", T, "datacenter", "datacenter", 15, "Harorat, namlik, suv sizishi va tutun signallari; jismoniy boshqaruv yo‘q.", "Сигналы температуры, влажности, протечки и дыма; физического управления нет.", "Temperature, humidity, leak and smoke alarms; no physical control.", "dc_alarms, dc_sources -> environment alarms with origin", ""),
    ("S13", "CCTV/NVR & VC Health", "connector", P, "monitoring", "cctv_onvif", None, "Kamera va yozuv xizmati mavjudligini kuzatadi; video mazmuni ko‘rilmaydi.", "Следит за доступностью камер и записи; содержимое видео не читается.", "Watches camera and recording availability; video content is not read.", "ONVIF health -> faults", ""),
    ("S14", "Capacity & SLA Analyst", "statistical", P, "monitoring", "monitoring", None, "Tarixdan sig‘im prognozi va SLA hisobotini tuzadi, noaniqlik bilan.", "Строит прогноз ёмкости и отчёт SLA по истории, с неопределённостью.", "Projects capacity and SLA from history, with uncertainty.", "monitoring history -> projections", "forecast.py"),
    ("S15", "Observability Pipeline Health", "rules", T, "monitoring logs collectors", "syslog collector_agent monitoring datacenter", 15, "Ko‘r nuqtalarni topadi: jim manbalar, to‘xtagan kollektorlar, yiqilgan vazifalar.", "Находит слепые зоны: молчащие источники, остановившиеся коллекторы, упавшие задачи.", "Finds blind spots: silent sources, stopped collectors, failed jobs.", "source and worker heartbeats -> missing feeds, blind spots", ""),
    # ---- C. Red Team / Security Assessment ----
    ("R01", "Assessment Scope Manager", "sql", T, "redteam", "", 60, "Ruxsatnomalar holati: amaldagi, tugayotgan va muddati o‘tganlar.", "Состояние допусков: действующие, истекающие и просроченные.", "The state of authorizations: valid, expiring and expired.", "scope_authorizations -> validated scope, expiry audit", ""),
    ("R02", "Passive Attack Surface Analyst", "connector", P, "redteam", "passive_dns", None, "O‘z domenlaringiz bo‘yicha ochiq aktivlarni passiv aniqlaydi.", "Пассивно находит открытые активы по собственным доменам.", "Passively finds exposed assets of owned domains.", "certificate and DNS metadata -> exposed assets", ""),
    ("R03", "Asset Port & Service Assessment", "rules", P, "redteam", "", None, "Tasdiqlangan skaner natijalaridan xizmat va versiyalarni ajratadi.", "Выделяет сервисы и версии из результатов утверждённых сканеров.", "Reads services and versions out of approved scanner results.", "scanner results -> service exposure", "lab_imports.py"),
    ("R04", "Web Application Audit", "rules", P, "redteam", "", None, "OWASP bo‘yicha passiv tekshiruv topilmalarini tuzatish bilan beradi.", "Даёт находки пассивной проверки по OWASP с исправлением.", "Gives passive OWASP findings with remediation.", "passive test reports -> verified findings", "webscan.py"),
    ("R05", "API Security Audit", "rules", P, "redteam", "", None, "OpenAPI va auth sozlamasidan avtorizatsiya va limit kamchiliklarini topadi.", "Находит недостатки авторизации и лимитов по OpenAPI и настройкам.", "Finds authorization and rate-limit gaps from OpenAPI and settings.", "OpenAPI spec -> findings", ""),
    ("R06", "Code Security SAST", "rules", P, "redteam", "github_readonly", None, "SARIF natijalaridan kod darajasidagi xavfni fayl/satr dalili bilan beradi.", "Даёт риски уровня кода из SARIF с файлом и строкой.", "Gives code-level risk from SARIF with file and line evidence.", "SARIF -> code findings", "pentest_import.py"),
    ("R07", "Dependency & SBOM Audit", "rules", P, "redteam", "plugin:dependency-track", None, "SBOM bo‘yicha zaif bog‘liqliklar va yangilash rejasini beradi.", "Даёт уязвимые зависимости и план обновления по SBOM.", "Gives vulnerable dependencies and an upgrade plan from the SBOM.", "SBOM -> vulnerable versions", "component_inventory.py"),
    ("R08", "IaC & Container Config Audit", "rules", P, "redteam", "iac_scan", None, "Terraform/K8s/Compose noto‘g‘ri sozlamalarini topadi.", "Находит ошибки конфигурации Terraform/K8s/Compose.", "Finds Terraform/K8s/Compose misconfigurations.", "IaC configs -> misconfigurations", ""),
    ("R09", "Identity & Access Audit", "rules", P, "redteam", "identity_events", None, "Ortiqcha va eskirgan imtiyozlarni topadi (faqat o‘qish).", "Находит лишние и устаревшие привилегии (только чтение).", "Finds excess and stale privileges (read only).", "roles and permissions -> least-privilege gaps", "iam.py"),
    ("R10", "Security Control Validation", "rules", P, "siem", "", None, "Sintetik zararsiz hodisalar bilan aniqlash qamrovini sinaydi.", "Проверяет покрытие обнаружения синтетическими безвредными событиями.", "Tests detection coverage with synthetic benign events.", "synthetic events -> pass/fail coverage", "purple_lab.py"),
    ("R11", "Vulnerability Verification & Remediation", "sql", T, "vulnerabilities", "", 60, "Takrorlar, qayta paydo bo‘lgan va muddati o‘tgan zaifliklarni ko‘rsatadi.", "Показывает дубликаты, вернувшиеся и просроченные уязвимости.", "Shows duplicate, reappeared and overdue vulnerabilities.", "vulnerabilities -> duplicates, reappeared, overdue, retest queue", ""),
    ("R12", "Purple Team & Assessment Report", "rules", P, "redteam", "", None, "Audit topilmalarini Blue Team aniqlash natijalari bilan birlashtiradi.", "Соединяет находки аудита с результатами обнаружения Blue Team.", "Joins assessment findings with Blue Team detection results.", "findings and detections -> remediation priorities", "purple.py"),
    # ---- D. AI Center / AI Security ----
    ("A01", "Model Registry & Router", "rules", P, "ai", "ai_gateway", None, "Model tanlash asosini va lokal/tashqi siyosatni ko‘rsatadi.", "Показывает обоснование выбора модели и политику локальный/внешний.", "Shows why a model was chosen and the local/external policy.", "model profiles -> selected model rationale", "ai.py"),
    ("A02", "RAG Knowledge Curator", "hybrid", P, "knowledge", "ai_gateway", None, "Tasdiqlangan hujjatlarni xeshlangan, versiyali bo‘laklarga ajratadi.", "Делит утверждённые документы на хэшированные версионные фрагменты.", "Turns approved documents into hashed, versioned chunks.", "documents -> chunks with citations", "knowledge.py, rag.py"),
    ("A03", "Prompt & Skill Registry", "rules", P, "ai", "", None, "Versiyali prompt shablonlari va ularning sinov natijalari.", "Версионные шаблоны промптов и результаты их тестов.", "Versioned prompt templates and their test results.", "templates -> approved prompt, diff", ""),
    ("A04", "AI Runtime Monitoring", "sql", T, "ai", "ai_gateway", 30, "Model so‘rovlari: soni, xatolar, kechikish va tokenlar.", "Запросы к моделям: число, ошибки, задержка и токены.", "Model requests: count, failures, latency and tokens.", "ai_usage -> throughput, latency, failures", ""),
    ("A05", "AI Prompt Injection Defense", "sql", T, "ai_defense", "ai_firewall", 30, "Prompt injection va jailbreak hodisalari hamda firewall amali.", "События prompt injection и jailbreak и действие файрвола.", "Prompt injection and jailbreak events and what the firewall did.", "ai_events -> injection attempts by action", ""),
    ("A06", "AI Agent Behavior Monitor", "rules", P, "ai_defense", "", None, "Agent harakatlarida kutilmagan doira va takroriy xatolarni topadi.", "Находит неожиданный охват и повторяющиеся сбои в действиях агентов.", "Finds unexpected scope and repeated failures in agent actions.", "agent actions -> anomalies", ""),
    ("A07", "AI Privacy & DLP", "sql", T, "ai_defense", "ai_firewall", 30, "Sir va shaxsiy ma’lumot sizishi hodisalari: bloklangan, yashirilgan, o‘tkazilgan.", "События утечки секретов и персональных данных: заблокировано, скрыто, пропущено.", "Secret and personal-data leak events: blocked, redacted, allowed.", "ai_events -> leak events by action", ""),
    ("A08", "AI Threat Signal Analyst", "hybrid", P, "ai_defense", "netflow", None, "Avtomatlashtirish belgilari bo‘yicha gipoteza beradi; trafikdan AI ishlatilganini aniq ayta olmaydi.", "Даёт гипотезу по признакам автоматизации; по трафику нельзя точно сказать об использовании AI.", "Gives a hypothesis from automation signs; traffic alone cannot prove AI use.", "indicators -> hypothesis with uncertainty", ""),
    ("A09", "AI Application Security Assessment", "rules", P, "ai_defense", "", None, "OWASP LLM xavflari bo‘yicha oflayn zararsiz baholash.", "Офлайн безвредная оценка по рискам OWASP LLM.", "Offline benign assessment against OWASP LLM risks.", "configs and evals -> risk assessment", ""),
    ("A10", "Model Evaluation & Grounding", "statistical", P, "ai", "", None, "Belgilangan to‘plamda aniqlik, tiyilish va iqtibos to‘g‘riligini o‘lchaydi.", "Измеряет точность, воздержание и корректность цитат на размеченном наборе.", "Measures accuracy, abstention and citation validity on a labeled set.", "eval dataset -> quality gate", ""),
    ("A11", "Model Resource & Cost Control", "statistical", P, "ai", "ai_gateway", None, "GPU/RAM/token kvotasi bo‘yicha byudjet va navbat tavsiyalari.", "Рекомендации по бюджету и очереди по квотам GPU/RAM/токенов.", "Budget and queue advice from GPU/RAM/token quotas.", "resource metrics -> budget, routing advice", "ai.py"),
    ("A12", "AI Supply Chain & Model Integrity", "rules", P, "ai", "", None, "Model artefaktlari cheksum va litsenziyasini yuklashdan oldin tekshiradi.", "Проверяет контрольные суммы и лицензии артефактов модели до загрузки.", "Verifies model artifact checksums and licences before loading.", "artifacts -> integrity status", ""),
    # ---- E. Command Center ----
    ("G01", "Orchestrator & Scheduler", "rules", T, "", "", 15, "Topshiriqlar navbati va holatlarini boshqaradi: takrorlash, timeout, bekor qilish.", "Ведёт очередь и состояния задач: повтор, тайм-аут, отмена.", "Runs the task queue and its states: retry, timeout, cancel.", "tasks -> queue state, stuck and failed runs", ""),
    ("G02", "Agent Registry & Health Manager", "rules", T, "", "", 15, "Agentlar reyestri va haqiqiy holatini jamlaydi.", "Сводит реестр агентов и их действительное состояние.", "Sums up the agent registry and each agent’s real state.", "registry, connector states -> health inventory", ""),
    ("G03", "Connector Lifecycle Engineer", "rules", T, "", "", 15, "Connectorlar holati va yangiligini tekshiradi; sirlar hech qachon ko‘rsatilmaydi.", "Проверяет состояние и свежесть коннекторов; секреты не показываются.", "Checks connector state and freshness; secrets are never shown.", "connector records -> state, freshness, gaps", ""),
    ("G04", "Policy & Access Guardian", "rules", T, "", "", 60, "Taklif qilingan amallarga deterministik ruxsat/rad qarori; LLM uni o‘zgartira olmaydi.", "Детерминированное разрешение/отказ для предложенных действий; LLM не может его изменить.", "A deterministic allow/deny for proposed actions; no model can override it.", "action plans -> verdicts and denials", ""),
    ("G05", "Evidence & Audit Custodian", "rules", T, "", "", 60, "Audit zanjiri butunligini tekshiradi.", "Проверяет целостность цепочки аудита.", "Verifies the integrity of the audit chain.", "audit chain -> integrity verdict", ""),
    ("G06", "QA / Independent Reviewer", "rules", T, "siem monitoring", "", 30, "Agent natijalarini mustaqil tekshiradi: dalilsiz faktlar, eskirgan ma’lumot, ziddiyatlar.", "Независимо проверяет выводы агентов: факты без доказательств, устаревшие данные, противоречия.", "Independently reviews agent outputs: facts without evidence, stale data, contradictions.", "agent outputs -> quality verdict, contradictions", ""),
    ("G07", "Risk & Business Impact Director", "rules", P, "", "", None, "Aktiv muhimligi va bog‘liqlik bo‘yicha operatsion xavf balli.", "Балл операционного риска по важности активов и зависимостям.", "An operational risk score from asset criticality and dependencies.", "cases, criticality -> risk score with reason", "priority.py, twin.py"),
    ("G08", "Approval & Change Coordinator", "rules", T, "", "", 15, "Muddatli inson tasdig‘i jarayoni: kutayotgan, muddati o‘tgan va hal qilingan rejalar.", "Процесс срочного одобрения человеком: ожидающие, просроченные и решённые планы.", "The time-bound human approval workflow: waiting, expired and decided plans.", "action plans -> approval queue, expiries", ""),
    ("G09", "Reporting & Notification Officer", "rules", P, "", "telegram mail", None, "Kunlik/haftalik/oylik dayjest va ixtiyoriy xabarnomalar.", "Ежедневные/недельные/месячные дайджесты и уведомления по согласию.", "Daily/weekly/monthly digests and opt-in notifications.", "verified metrics -> digest, export", "briefing.py, documents.py"),
    ("G10", "Knowledge & Feedback Manager", "rules", P, "", "", None, "Analitik tuzatishlarini belgilangan fikr-mulohaza sifatida saqlaydi.", "Хранит правки аналитиков как размеченную обратную связь.", "Keeps analyst corrections as labeled feedback.", "corrections -> labeled feedback", "casework.py"),
    ("G11", "AI SOC Director", "rules", T, "siem alerts incidents vulnerabilities monitoring datacenter ai_defense logs collectors", "", 60, "Rahbarga dalilli xulosa: umumiy holat, tasdiqlangan xavflar, ko‘rinmayotgan ma’lumotlar va tasdiq kutayotgan takliflar.", "Доказательная сводка для руководителя: общее состояние, подтверждённые риски, невидимые данные и предложения, ждущие одобрения.", "A grounded briefing for the head: overall state, confirmed risks, what cannot be seen and proposals awaiting approval.", "verified records, agent outputs -> executive briefing with evidence links", ""),
    # ---- C: the attached SOCs and their controls. Each reads what the assessment engine stored; none of them judges a control itself.
    ("C01", "Federated SOC Governance & Scope", "rules", T, "", "control_assessment", 60, "Biriktirilgan SOC va obyektlar reyestri: kim ulangan, kim jim, kimning ro‘yxatdan o‘tishi tugallanmagan.", "Реестр подключённых SOC и объектов: кто на связи, кто молчит, чьё подключение не завершено.", "The registry of attached SOCs and sites: who reports, who fell silent, whose onboarding is unfinished.", "attached units, last verified results -> scope and link state with gaps", ""),
    ("C02", "Security Requirements & Control Catalog", "rules", T, "", "control_assessment", 60, "Nazorat profillari: qaysi versiya kuchda, qaysi biri ko‘rib chiqish yoki tasdiq kutmoqda, tasdiq muhri butunmi.", "Профили контролей: какая версия действует, какая ждёт проверки или утверждения, цела ли печать утверждения.", "Control profiles: which version is in force, which waits for review or approval, whether the approval seal is intact.", "control profiles, assignments -> catalogue state and coverage of the 26 domains", ""),
    ("C03", "Continuous Control Assessment", "rules", T, "", "control_assessment", 60, "Uzluksiz baholash natijasi: nechta nazorat tekshirildi, nechtasi o‘tdi, nechtasi o‘tmadi va nechtasi noma’lum.", "Итог непрерывной оценки: сколько контролей проверено, сколько пройдено, не пройдено и неизвестно.", "The standing of continuous assessment: how many controls were checked, passed, failed and remain unknown.", "control results -> counts, coverage and what is not known", "assessment.py"),
    ("C04", "Secure Baseline & Configuration Drift", "rules", T, "", "control_assessment", 60, "Xavfsiz konfiguratsiya nazoratlari va og‘ish: avval o‘tgan, endi o‘tmayotgan nazoratlar.", "Контроли безопасной конфигурации и дрейф: что раньше проходило, а теперь нет.", "Secure configuration controls and drift: what passed before and fails now.", "configuration control results, previous results -> deviations and drift", "control_audit.py"),
    ("C05", "Identity Governance & Privilege Assurance", "rules", T, "", "control_assessment", 60, "Hisob va huquqlar nazoratlari: ikkinchi omil, muddati o‘tgan hisoblar, imtiyozlarni qayta ko‘rish.", "Контроли учётных записей и прав: второй фактор, просроченные записи, пересмотр привилегий.", "Identity controls: second factor, expired accounts, privilege reviews.", "identity control results -> deviations, unknowns and reviews owed", "mfa.py"),
    ("C06", "Data Governance & Privacy Assurance", "rules", T, "", "control_assessment", 60, "Ma’lumotlar va kalitlar nazoratlari: tasnif, shifrlash, sertifikat muddatlari — hozircha faqat tekshirilgan bayonotlar asosida.", "Контроли данных и ключей: классификация, шифрование, сроки сертификатов — пока только по проверенным заявлениям.", "Data and key controls: classification, encryption, certificate terms; for now on verified statements only.", "data control results, attestations -> what is attested and what is owed", ""),
    ("C07", "SOC Operational & Detection Assurance", "rules", T, "", "control_assessment", 60, "SOC ishlashi: jurnal manbalari, aniqlash qoidalari sinovi, zararsiz namunalardagi natija, insident mas’ullari.", "Работа SOC: источники журналов, тесты правил обнаружения, результат на безвредных образцах, ответственные за инциденты.", "How the SOC works: log sources, detection rule tests, results on harmless samples, incident ownership.", "detection and operations control results -> proven, failed and unknown", "assurance.py"),
    ("C08", "Asset, Vulnerability & Patch Assurance", "rules", T, "", "control_assessment", 60, "Aktivlar va zaifliklar nazoratlari: hisobga olish, kuzatuv qamrovi, muddatlar, ekspluatatsiya qilinayotgan zaifliklar.", "Контроли активов и уязвимостей: учёт, охват наблюдением, сроки, эксплуатируемые уязвимости.", "Asset and vulnerability controls: inventory, watch coverage, deadlines, exploited vulnerabilities.", "asset and vulnerability control results -> deviations and unknowns", "vulnerabilities.py"),
    ("C09", "Resilience, Backup & Physical Control Assurance", "rules", T, "", "control_assessment", 60, "Uzluksizlik va jismoniy xavfsizlik nazoratlari: data markaz signallari, tiklash sinovi, kirish huquqlarini qayta ko‘rish.", "Контроли непрерывности и физической безопасности: сигналы ЦОД, тест восстановления, пересмотр доступа.", "Resilience and physical controls: data centre alarms, restore tests, access reviews.", "resilience control results, attestations -> deviations and reviews owed", "datacenter.py"),
    ("C10", "Supplier, Contract & Supply Chain Assurance", "rules", T, "", "control_assessment", 60, "Yetkazib beruvchilar nazoratlari: baholash va shartnoma talablari — faqat tekshirilgan bayonotlar asosida.", "Контроли поставщиков: оценка и требования договоров — только по проверенным заявлениям.", "Supplier controls: assessment and contract requirements, on verified statements only.", "supplier control results, attestations -> what is attested and what is owed", ""),
    ("C11", "Risk Treatment, Exceptions & CAPA", "rules", T, "", "control_assessment", 60, "Kamchiliklarni bartaraf etish: ochiq va muddati o‘tgan ishlar, mas’ulsiz ishlar, muddati tugagan istisnolar, takrorlanishlar.", "Устранение недостатков: открытые и просроченные работы, работы без ответственного, истёкшие исключения, повторы.", "Corrective actions: open and overdue work, work without an owner, lapsed exceptions, recurrences.", "corrective actions, exceptions -> what is open, overdue, accepted and lapsed", ""),
    ("C12", "Independent Compliance Audit & Reporting", "rules", T, "", "control_assessment", 60, "Mustaqil xulosa: nima tekshirildi, nima isbotlandi, nima noma’lum va ikkinchi shaxs qarorini kutayotgan narsalar.", "Независимое заключение: что проверено, что доказано, что неизвестно и что ждёт решения второго лица.", "The independent conclusion: what was checked, what was proven, what is unknown and what waits for a second person.", "control results, pending decisions -> scoped conclusion with its limits", ""),
]  # fmt: skip


def _slug(name: str) -> str:
    return re.sub(r"[^a-z0-9]+", "-", name.lower()).strip("-")


def _agent(row: tuple) -> dict:
    key, name, kind, level, modules, connectors, minutes, uz, ru, en, flow, reuse = row
    reads, _, answers = flow.partition(" -> ")
    needs = connectors.split()
    return {
        "id": key,
        "slug": _slug(name),
        "name": name,
        "group": GROUPS[key[0]],
        "kind": kind,
        "implementation": level,
        "version": VERSION,
        "policy_version": POLICY_VERSION,
        "purpose": {"uz": uz, "ru": ru, "en": en},
        # Every reader needs the command center itself; these are the modules whose records the agent speaks about.
        "scopes": [{"module": m, "action": "view"} for m in modules.split()],
        "connectors": needs,
        "triggers": ["manual", "scheduled"] if minutes else ["manual"],
        "schedule_minutes": minutes,
        "inputs": [x.strip() for x in reads.split(",")],
        "outputs": [x.strip() for x in answers.split(",")],
        # Typed, read-only tools: nothing else can be called on the agent's behalf.
        "tools": [f"read:{x.strip()}" for x in reads.split(",")] if level != P else [],
        "reuse": [x.strip() for x in reuse.split(",") if x.strip()],
    }


AGENTS: dict[str, dict] = {row[0]: _agent(row) for row in _ROWS}

INPUT_SCHEMA = {
    "type": "object",
    "additionalProperties": False,
    "required": ["hours"],
    "properties": {
        "hours": {"type": "integer", "minimum": 1, "maximum": 720},
        "idempotency_key": {"type": "string", "minLength": 8, "maxLength": 64},
    },
}
_LINE = {"type": "object", "required": ["code", "refs"], "properties": {"code": {"type": "string"}, "params": {"type": "object"}, "refs": {"type": "array"}}}  # fmt: skip
OUTPUT_SCHEMA = {
    "type": "object",
    "additionalProperties": False,
    "required": ["status", "summary", "severity", "confidence", "observed_from", "observed_to", "facts", "hypotheses", "missing_data", "recommendations", "proposed_actions", "approval_needed", "freshness", "rule_version", "demo"],
    "properties": {
        "status": {"enum": ["ok", "evidence_insufficient"]},
        "summary": _LINE,
        "severity": {"enum": ["critical", "high", "medium", "low", "information"]},
        "confidence": {"type": "number", "minimum": 0, "maximum": 1},
        "observed_from": {"type": "string"},
        "observed_to": {"type": "string"},
        "facts": {"type": "array", "items": _LINE},
        "hypotheses": {"type": "array", "items": _LINE},
        "missing_data": {"type": "array", "items": {"type": "string"}},
        "recommendations": {"type": "array", "items": {"type": "string"}},
        "proposed_actions": {"type": "array", "items": {"type": "string"}},
        "approval_needed": {"type": "boolean"},
        "freshness": {"type": "object", "required": ["newest_at", "age_seconds", "stale"]},
        "rule_version": {"type": "string"},
        "demo": {"type": "boolean"},
    },
}  # fmt: skip


def manifest() -> dict:
    """The whole catalogue as one document: docs/agents/agent_registry.json is exactly this."""
    return {
        "version": VERSION,
        "policy_version": POLICY_VERSION,
        "counts": EXPECTED,
        "input_schema": INPUT_SCHEMA,
        "output_schema": OUTPUT_SCHEMA,
        "agents": list(AGENTS.values()),
        "connectors": [
            {"key": key, "name": name, "category": category, "priority": priority, "adapter": adapter, "page": page, "verification": proof}
            for key, (name, category, priority, adapter, page, proof) in CONNECTORS.items()
        ],
    }  # fmt: skip
