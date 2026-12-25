# Funksiyalar inventari

Bu ro‘yxat koddan olingan (menyu: `apps/web/app/workspaces.ts`). Solishtirish asosi: `87a2f60` (GitHub #66).

- Eski sahifalar: 56. Yo‘qolgani: **0**. Hozir: 90.
- Eski API endpointlar: 167. Yo‘qolgani: **0**. Hozir: 377.
- Menyudagi barcha havolalar (administrator, Professional rejim: 106 ta) brauzerda ochib tekshirildi: 404 yo‘q, JavaScript xatosi yo‘q, har biri o‘z yo‘nalishida qoldi.

## Eski sahifalar hozir qayerda

| Sahifa | Hozirgi joyi |
|---|---|
| `/` | Yo‘nalish tanlash sahifasi (eski ko‘rinish: Sozlamalar › Bo‘limlar xaritasi) |
| `/[module]` | Rejadagi modullar sahifasi |
| `/account/password` | Hisob menyusi, Sozlamalar |
| `/account/telegram` | Hisob menyusi, Sozlamalar |
| `/agents` | AI Center › Agentlar |
| `/ai` | AI Center › AI Copilot; AI Center › Dashboards; AI Center › Umumiy holat |
| `/ai-defense` | AI Center › AI Defense |
| `/ai-defense/assets` | AI Center › AI aktivlari |
| `/ai-defense/events` | AI Center › AI tahdidlari |
| `/ai-models` | AI Center › Modellar |
| `/ai-shield` | AI Center › AI Firewall |
| `/alerts` | System Monitoring › Alertlar |
| `/assessment` | Red Team › Security Assessments |
| `/assessment/[kind]/[key]` | Ro‘yxatdan ochiladi: Red Team › Security Assessments |
| `/assets` | Red Team › Aktivlar; System Monitoring › Qurilmalar |
| `/automation` | Blue Team › SOAR |
| `/blue` | Blue Team › Dashboards; Blue Team › SOC |
| `/collectors` | System Monitoring › Collectors |
| `/configs` | System Monitoring › Konfiguratsiyalar |
| `/control-audit` | Red Team › Configuration Audit |
| `/control-audit/[id]` | Ro‘yxatdan ochiladi: Red Team › Configuration Audit |
| `/defense` | Blue Team › Detection Rules |
| `/hunting` | Blue Team › Investigation |
| `/incidents` | Blue Team › Incidentlar |
| `/incidents/[id]` | Ro‘yxatdan ochiladi: Blue Team › Incidentlar |
| `/integrations` | Blue Team › Threat Intelligence |
| `/kb` | Blue Team › Xavfsizlik bilimlari |
| `/kb/cve/[cve]` | Blue Team › Xavfsizlik bilimlari ichidan |
| `/kb/cwe/[cwe]` | Blue Team › Xavfsizlik bilimlari ichidan |
| `/kb/sigma/[rule]` | Blue Team › Xavfsizlik bilimlari ichidan |
| `/knowledge` | AI Center › Bilimlar bazasi |
| `/logs` | System Monitoring › Faollik jurnali |
| `/malware` | Blue Team › Endpoint Security |
| `/malware/[id]` | Ro‘yxatdan ochiladi: Blue Team › Endpoint Security |
| `/mitre` | Blue Team › MITRE ATT&CK |
| `/mitre/[technique]` | Ro‘yxatdan ochiladi: Blue Team › MITRE ATT&CK |
| `/monitoring` | System Monitoring › Tekshiruvlar |
| `/operations` | System Monitoring › Operatsiyalar |
| `/pentest` | Red Team › Pentest markazi |
| `/pentest/[id]` | Ro‘yxatdan ochiladi: Red Team › Pentest markazi |
| `/platform` | Hisob menyusi (operator), Sozlamalar |
| `/playbooks` | Blue Team › Playbooks |
| `/red` | Red Team › Auditlar; Red Team › Dashboards |
| `/redteam-ai` | Red Team › AI sinov rejasi |
| `/redteam-ai/[id]` | Ro‘yxatdan ochiladi: Red Team › AI sinov rejasi |
| `/scope` | Red Team › Ruxsat doirasi |
| `/security` | /blue ga yo‘naltiradi |
| `/siem` | Blue Team › SIEM |
| `/sign-in` | Kirish sahifasi |
| `/status` | System Monitoring › Dashboards; System Monitoring › Umumiy holat |
| `/syslog` | System Monitoring › Syslog |
| `/systems` | System Monitoring › Applications |
| `/threat-map` | Blue Team › Hujumlar xaritasi |
| `/topology` | System Monitoring › Topologiya |
| `/vulnerabilities` | Red Team › Topilmalar |
| `/webscan` | Red Team › Web Security Reports |
| `/` | Yo‘nalish tanlash sahifasi (eski ko‘rinish: Sozlamalar › Bo‘limlar xaritasi) |

`/status`, `/blue`, `/red`, `/ai` endi bir ekranli dashboard. Oldingi uzun sahifa to‘liq saqlangan: menyuning birinchi bandi (`?view=details`).

## Yo‘nalish menyulari

### System Monitoring

| Guruh | Band | Manzil |
|---|---|---|
| Asosiy | Umumiy holat | `/status?view=details` |
| Asosiy | Dashboards | `/status` |
| Asosiy | Qurilmalar | `/assets` |
| Asosiy | Serverlar | `/dashboards/tpl:servers` |
| Asosiy | Tarmoq | `/dashboards/tpl:network` |
| Asosiy | VPN | `/dashboards/tpl:vpn` |
| Asosiy | Topologiya | `/topology` |
| Asosiy | Alertlar | `/alerts` |
| Platforma | Interfeyslar | `/dashboards/tpl:interfaces` |
| Platforma | Virtualizatsiya | `/discover?ds=assets (device.kind:vm)` |
| Platforma | Storage | `/dashboards/tpl:storage` |
| Platforma | Database | `/topics/database` |
| Platforma | Applications | `/systems` |
| Platforma | Services | `/dashboards/tpl:services` |
| Platforma | Containers | `/dashboards/tpl:containers` |
| Data Center | Hardware Health | `/dashboards/tpl:hardware` |
| Data Center | UPS | `/topics/ups` |
| Data Center | Data Center | `/topics/datacenter` |
| Yig‘ish | Collectors | `/collectors` |
| Yig‘ish | Agentlar | `/topics/host-agents` |
| Yig‘ish | Tekshiruvlar | `/monitoring` |
| Yig‘ish | Integratsiyalar | `/connections` |
| Loglar va o‘zgarishlar | Barcha dashboardlar | `/dashboards` |
| Loglar va o‘zgarishlar | Discover | `/discover` |
| Loglar va o‘zgarishlar | Faollik jurnali | `/logs` |
| Loglar va o‘zgarishlar | Syslog | `/syslog` |
| Loglar va o‘zgarishlar | Konfiguratsiyalar | `/configs` |
| Loglar va o‘zgarishlar | Operatsiyalar | `/operations` |
| Asosiy | Hisobotlar | `/reports` |
| Asosiy | Sozlamalar | `/settings` |

### Blue Team

| Guruh | Band | Manzil |
|---|---|---|
| Asosiy | SOC | `/blue?view=details` |
| Asosiy | Dashboards | `/blue` |
| Asosiy | SIEM | `/siem` |
| Asosiy | Alertlar | `/discover?ds=soc_alerts` |
| Asosiy | Incidentlar | `/incidents` |
| Asosiy | Loglar | `/discover?ds=logs` |
| Asosiy | Tahlil | `/dashboards/tpl:soc-overview` |
| Tahlil | Barcha dashboardlar | `/dashboards` |
| Tahlil | Discover | `/discover` |
| Tahlil | Investigation | `/hunting` |
| Tahlil | Threat Intelligence | `/integrations` |
| Tahlil | Integratsiyalar | `/connections` |
| Tahlil | SOC konsoli | `/soc` |
| Tahlil | Hujumlar xaritasi | `/threat-map` |
| Aniqlash | Detection Rules | `/defense` |
| Aniqlash | Correlation Rules | `/topics/correlation` |
| Aniqlash | Firewall Analytics | `/dashboards/tpl:attack-analytics` |
| Aniqlash | Network Security | `/dashboards/tpl:threat-geography` |
| Aniqlash | Endpoint Security | `/malware` |
| Aniqlash | IDS/IPS | `/discover?ds=events (event.category:(ips OR ids OR exploit))` |
| Aniqlash | VPN Analytics | `/dashboards/tpl:vpn` |
| Aniqlash | Kirish urinishlari | `/dashboards/tpl:authentication` |
| Aniqlash | MITRE ATT&CK | `/mitre` |
| Javob choralari | Digital Forensics | `/topics/forensics` |
| Javob choralari | Case Management | `/dashboards/tpl:incidents` |
| Javob choralari | SOAR | `/automation` |
| Javob choralari | Shift Management | `/topics/shifts` |
| Javob choralari | Playbooks | `/playbooks` |
| Bilim | Xavfsizlik bilimlari | `/kb` |
| Bilim | O‘rganish | `/learning` |
| Bilim | Integratsiyalar | `/connections` |
| Asosiy | Hisobotlar | `/reports` |
| Asosiy | Sozlamalar | `/settings` |

### Red Team

| Guruh | Band | Manzil |
|---|---|---|
| Asosiy | Auditlar | `/red?view=details` |
| Asosiy | Dashboards | `/red` |
| Asosiy | Ruxsat doirasi | `/scope` |
| Asosiy | Aktivlar | `/assets` |
| Asosiy | Topilmalar | `/vulnerabilities` |
| Asosiy | Dalillar | `/topics/evidence` |
| Asosiy | Qayta tekshiruv | `/discover?ds=vulnerabilities (status:fixed)` |
| Reja va ruxsat | Security Assessments | `/assessment` |
| Reja va ruxsat | Pentest markazi | `/pentest` |
| Reja va ruxsat | AI sinov rejasi | `/redteam-ai` |
| Reja va ruxsat | Laboratoriya | `/lab` |
| Tekshiruv hisobotlari | Configuration Audit | `/control-audit` |
| Tekshiruv hisobotlari | Web Security Reports | `/webscan` |
| Tekshiruv hisobotlari | Network Security Reports | `/dashboards/tpl:audits` |
| Tuzatish | Vulnerability Management | `/discover?ds=vulnerabilities` |
| Tuzatish | Risk Management | `/dashboards/tpl:risk-findings` |
| Tuzatish | Remediation | `/dashboards/tpl:remediation` |
| Tuzatish | Mas’ullar | `/dashboards/tpl:ownership` |
| Tuzatish | Barcha dashboardlar | `/dashboards` |
| Tuzatish | Discover | `/discover` |
| Tuzatish | Integratsiyalar | `/connections` |
| Asosiy | Hisobotlar | `/reports` |
| Asosiy | Sozlamalar | `/settings` |

### AI Center

| Guruh | Band | Manzil |
|---|---|---|
| Asosiy | Umumiy holat | `/ai?view=details` |
| Asosiy | Dashboards | `/ai` |
| Asosiy | Modellar | `/ai-models` |
| Asosiy | Agentlar | `/agents` |
| Asosiy | Bilimlar bazasi | `/knowledge` |
| Asosiy | So‘rovlar | `/discover?ds=ai_requests` |
| Asosiy | Resurslar | `/dashboards/tpl:ai-resources` |
| Asosiy | Audit | `/topics/ai-audit` |
| Foydalanish | AI Copilot | `/ai?view=details#ask` |
| Foydalanish | Prompt Management | `/topics/prompts` |
| Foydalanish | AI Analytics | `/dashboards/tpl:ai-requests` |
| Foydalanish | Model Performance | `/dashboards/tpl:ai-performance` |
| Foydalanish | GPU Monitoring | `/topics/gpu` |
| Foydalanish | Barcha dashboardlar | `/dashboards` |
| Foydalanish | Discover | `/discover` |
| Himoya va audit | AI Defense | `/ai-defense` |
| Himoya va audit | AI tahdidlari | `/ai-defense/events` |
| Himoya va audit | Tahdidlar tahlili | `/dashboards/tpl:ai-threats` |
| Himoya va audit | AI Firewall | `/ai-shield` |
| Himoya va audit | AI aktivlari | `/ai-defense/assets` |
| Himoya va audit | AI Integrations | `/connections` |
| Asosiy | Hisobotlar | `/reports` |
| Asosiy | Sozlamalar | `/settings` |

## Aqlli tahlil modullari (041-migratsiya)

| Modul | Sahifa | API | Jadval | Ruxsat | Kod |
|---|---|---|---|---|---|
| Xavfsizlik pasporti, aktiv identifikatsiyasi | `/passport` | `/passport*` | asset_details, asset_identifiers, identity_decisions, passport_versions | assets | `passport.py`, `intel/assets.tsx` |
| Qamrov, ko‘r nuqtalar, ma’lumot sifati | `/coverage` | `/coverage` | score_history | monitoring | `coverage.py`, `intel/assets.tsx` |
| Xavfsizlik ballari | `/scores` | `/coverage/scores` | score_history, score_weights | monitoring | `coverage.py`, `intel/assets.tsx` |
| Digital Twin, simulyatsiya | `/twin` | `/twin*` | twin_nodes, twin_links | topology | `twin.py`, `intel/twin.tsx` |
| Bilimlar grafi | `/graph` | `/twin/graph` | mavjud jadvallar | assets | `twin.py`, `intel/twin.tsx` |
| Tergov | `/investigate` | `/investigations*` | investigations, investigation_notes | incidents | `investigate.py`, `intel/cases.tsx` |
| Incident Replay | `/replay` | `/replay` | mavjud jadvallar | siem | `investigate.py`, `intel/replay.tsx` |
| Aniqlash qoidalari | `/detections` | `/detections*` | detection_rules, detection_history | siem, automation | `sigma.py`, `detections.py`, `intel/defence.tsx` |
| Purple Intelligence | `/purple` | `/purple/red`, `/purple/blue` | mavjud jadvallar | vulnerabilities, siem | `purple.py`, `intel/defence.tsx` |
| Dalillar markazi | `/evidence` | `/evidence*` | evidence_items, evidence_log | incidents | `casework.py`, `intel/cases.tsx` |
| Saboqlar, smena, kalendar | `/lessons`, `/handover`, `/calendar` | `/lessons*`, `/handovers*`, `/calendar*` | lessons, shift_handovers, calendar_items | incidents, assets | `casework.py`, `intel/cases.tsx` |
| Integratsiyalar markazi, pluginlar | `/engine` | `/engine*`, `/ingest/{id}` | connectors, connector_log, org_plugins, org_indicators | datasources | `engine.py`, `plugins/*.json`, `intel/desk.tsx` |
| Self-Healing | `/healing` | `/healing*` | recovery_policy, recovery_runs | monitoring, approvals | `healing.py`, `intel/defence.tsx` |
| Proaktiv tahlil, yordamchi, o‘zgarishlar, baseline | `/insight` | `/insight*` | advice_state | overview, ai, monitoring | `insight.py`, `intel/desk.tsx` |
| Rasmiy hisobotlar | `/briefings` | `/briefings*` | briefings | reports | `briefing.py`, `documents.py`, `intel/desk.tsx` |
| Ikki bosqichli kirish | `/account/password` | `/auth/mfa*` | account_mfa | shaxsiy | `mfa.py`, `intel/desk.tsx` |

Testlar: `tests/test_intelligence_rules.py` (21), `tests/test_intelligence_live.py` (25), `scripts/intelligence-browser.mjs` (11), `scripts/intel-words.test.mjs` (5).


## To‘rtinchi bosqich modullari (043–046-migratsiya)

| Modul | Sahifa | API | Kod | Jadvallar |
|---|---|---|---|---|
| Data Center | `/datacenter` | `/datacenter/*` | `datacenter.py`, `dc_protocols.py` | `dc_*` |
| Alert guruhlari | `/alert-groups` | `/alert-groups/*`, `/maintenance` | `autopilot.py` | `alert_*`, `maintenance_windows` |
| Avtomatik tergov | `/investigate` | `/investigations/*` | `autopilot.py`, `investigate.py`, `case_report.py`, `second_look.py`, `exchange.py` | `investigation_versions`, `investigation_log` |
| Vazifalar jadvali | `/schedule` | `/schedule/*` | `schedule.py` | `job_settings`, `job_runs` |
| Prognozlar | `/datacenter?tab=forecast` | `/forecasts` | `forecast.py` | `forecasts` |
| Talablar va dalillar | `/assurance` | `/assurance/*` | `assurance.py`, `standards/` | `control_records`, `control_history` |
| Himoya sinovlari | `/exercises` | `/exercises/*` | `assurance.py`, `scenarios.json` | `exercise_runs` |
| 3D ko‘rinish | Data Center, Topologiya, Digital Twin, dashboard paneli `bars3d` | — | `app/viz/` | — |
