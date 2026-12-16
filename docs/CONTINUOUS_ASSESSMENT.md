# Continuous assessment (Red Team)

`/<locale>/assessment` (Red Team → Test). Every inventory device, phone/tablet and AI asset is re-assessed
automatically every 10 minutes by the agent worker (`assessment.run_due`, called from `agent.run_once`), right after
anyone saves a profile, adds or edits a phone, and on "Check now". **New systems are picked up on the next cycle**
without anyone starting a check. A finding that the next cycle no longer sees is closed automatically (re-verified),
and one that comes back is reopened with a counter.

## Safety boundary

Nazar **never logs in to a device and never probes it here**. The assessment uses only what Nazar already has:

- monitoring samples, SNMP facts read by collectors, open vulnerabilities, severe attacks seen in the SIEM;
- AI assets, AI events and the AI Firewall policy;
- an **expert profile** a person records per device or phone: type, OS/firmware versions, last update, open ports
  and a yes / no / not-checked checklist.

Active testing stays in the scope-gated tools: Scope Manager, Web checks (passive ZAP), Pentest. Unchecked
checklist items never create findings.

## Checks

| Area | Checks (finding code) |
|---|---|
| Infrastructure | not profiled, not monitored, SNMP v2c / auth failure, end-of-life OS or firmware (`END_OF_LIFE` table, vendor dates), no updates for a year, risky open ports (Telnet, FTP, Docker API, ADB, VNC, RDP, SMB, Redis/MongoDB/Elasticsearch, MQTT, UPnP, RTSP, SNMP; ports expected for the device class are not flagged), admin page without HTTPS, default password, internet-exposed, no backup, admin without MFA, no EDR, disk not encrypted, users as admins, no logging, open/overdue vulnerabilities, under attack in 24 h, public address |
| IoT and cameras | all of the above plus: not segmented, vendor no longer supports it, vendor P2P cloud on |
| Phones and tablets | OS below the oldest supported major (`MOBILE_MIN_SUPPORTED`, reviewed yearly; 2026-12: Android 14, iOS 18), security patch older than 90/180 days, rooted/jailbroken, no screen lock, not encrypted, wireless or USB debugging, unknown sources, Play Protect off, not managed by MDM |
| AI systems | shadow AI, confidential/personal data to a cloud AI, endpoint over plain HTTP, agent/MCP server with sensitive data (OWASP LLM06), no owner, open high-severity AI events; organization-wide: AI Firewall only monitoring while AI is in use |

Risk per system = critical 40, high 15, medium 5, low 1, capped at 100. The overview shows open problems by
area (stacked bar with a table view), what changed (new / fixed timeline), systems by risk and expert-review
coverage. Each system has a printable expert report with every open problem, its evidence and **how to fix it**
(uz/ru/en), and the list of fixes confirmed by a re-check.

New critical/high findings are written to the activity log (category `security`).

Data: migration `031_assessment.sql` (`device_profiles`, `mobile_devices`, `assessment_subjects`,
`assessment_findings`, `assessment_state`). API: `GET /assessment`, `POST /assessment/run`,
`GET /assessment/subjects/{kind}/{key}`, `PUT /assessment/profiles/{asset_id}`, `POST|PUT|DELETE /assessment/mobile`.
Code: `apps/api/sentinel_api/assessment.py`; tests `apps/api/tests/test_assessment.py` and
`apps/web/scripts/secops-browser.mjs`.
