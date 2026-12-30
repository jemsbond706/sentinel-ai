# NAZAR connector matrix

Generated from `agent_registry.CONNECTORS`. Do not edit by hand.

**57 connectors in the catalogue: 30 with an adapter in this repository, 27 planned (no adapter code).**

The *runtime* state of a connector is computed per organization by `agent_connectors.states()` and is never stored:

| State | Meaning |
|---|---|
| `NOT_CONFIGURED` | Nothing is set up in this organization. The default for every new organization. |
| `CONNECTED` | Set up, and data arrived inside the freshness window. |
| `DEGRADED` | Data arrives, but some of its instances are failing. |
| `STALE` | Set up, but data stopped arriving (older than the freshness window) or never arrived. |
| `ERROR` | Every switched-on instance is failing. |
| `DISABLED` | Set up, but every instance is switched off by the organization. |
| `UNSUPPORTED` | The catalogue names it, but no adapter exists yet. Always the state of a *planned* connector. |

No connector is shown as connected because a name exists: without a credential, an address or arriving data the state is `NOT_CONFIGURED`.
No real device was asked while building this; `verification` below is `contract_tested` (mock or synthetic fixtures) at best.

| Key | Connector | Category | Priority | Adapter | Verification | Set up at | Used by |
|---|---|---|---|---|---|---|---|
| `ai_firewall` | AI Firewall events | ai | P0 | built | contract_tested | `/ai-shield` | A05, A07 |
| `ai_gateway` | Local model endpoint behind the AI Firewall | ai | P0 | built | contract_tested | `/ai-models` | A01, A02, A04, A11 |
| `collector_agent` | Nazar collector agent inside the network | monitoring | P0 | built | contract_tested | `/collectors` | S01, S02, S15 |
| `control_assessment` | Control assessment results (Nazar's own read-only engine) | grc | P0 | built | contract_tested | `/command/compliance` | C01, C02, C03, C04, C05, C06, C07, C08, C09, C10, C11, C12 |
| `data_sources` | Outside databases and monitoring systems (PostgreSQL, MySQL, MongoDB, Elastic, Prometheus) | data | P0 | built | contract_tested | `/connections` | S08 |
| `datacenter` | Data centre sources: SNMP, Modbus, NUT, Redfish, Zabbix, InfluxDB (read only) | datacenter | P0 | built | contract_tested | `/datacenter` | B02, S11, S12, S15 |
| `firewall_events` | NGFW events over syslog (FortiGate, Palo Alto, Sophos) | ngfw | P0 | built | contract_tested | `/siem` | B01, B02, B04, B06, B15, B16, B17, B18, B21, B26, B30, S04 |
| `mail` | Alert mail (opt-in) | notify | P0 | built | contract_tested | `/settings` | G09 |
| `monitoring` | Reachability checks of registered devices | monitoring | P0 | built | contract_tested | `/monitoring` | B02, B30, S01, S09, S14, S15 |
| `plugin:grafana-alerts` | Grafana alerts | monitoring | P0 | built | contract_tested | `/engine` | — |
| `plugin:librenms` | LibreNMS | monitoring | P0 | built | contract_tested | `/engine` | — |
| `plugin:misp` | MISP | threat_intel | P0 | built | contract_tested | `/engine` | — |
| `plugin:netbox` | NetBox | inventory | P0 | built | contract_tested | `/engine` | B27 |
| `plugin:ocsf-detection` | OCSF detection findings | logs | P0 | built | contract_tested | `/engine` | — |
| `plugin:osquery-results` | osquery results | edr | P0 | built | contract_tested | `/engine` | B07 |
| `plugin:otlp-logs` | OpenTelemetry logs (OTLP) | logs | P0 | built | contract_tested | `/engine` | — |
| `plugin:suricata-eve` | Suricata EVE JSON | ndr | P0 | built | contract_tested | `/engine` | B05 |
| `plugin:taxii` | STIX 2.1 over TAXII 2.1 | threat_intel | P0 | built | contract_tested | `/engine` | — |
| `plugin:wazuh-alerts` | Wazuh alerts | edr | P0 | built | contract_tested | `/engine` | B07 |
| `plugin:zeek-notice` | Zeek notice log | ndr | P0 | built | contract_tested | `/engine` | B05 |
| `syslog` | Syslog RFC 3164/5424, CEF, LEEF, JSON | logs | P0 | built | contract_tested | `/syslog` | B01, B03, B15, S15 |
| `telegram` | Telegram notifications (opt-in) | notify | P0 | built | contract_tested | `/settings` | G09 |
| `threat_feeds` | CISA KEV, FIRST EPSS and public blocklists | threat_intel | P0 | built | contract_tested | `/integrations` | B14, B18, B25 |
| `plugin:defectdojo` | DefectDojo findings | vulnerability | P1 | built | contract_tested | `/engine` | — |
| `plugin:dependency-track` | Dependency-Track (SBOM findings) | vulnerability | P1 | built | contract_tested | `/engine` | R07 |
| `plugin:falco` | Falco runtime events | cloud | P1 | built | contract_tested | `/engine` | B11 |
| `plugin:guardduty` | AWS GuardDuty findings | cloud | P1 | built | contract_tested | `/engine` | B11 |
| `plugin:microsoft-alerts` | Microsoft security alerts | edr | P1 | built | contract_tested | `/engine` | — |
| `plugin:proxmox-vm` | Proxmox virtual machines | virtualization | P1 | built | contract_tested | `/engine` | S06 |
| `plugin:splunk-webhook` | Splunk alert webhook | siem | P1 | built | contract_tested | `/engine` | — |
| `backup_jobs` | Backup job and restore reports | backup | P0 | planned | none | — | B24, S10 |
| `fortigate_control` | FortiGate change adapter (off by default, approval only) | ngfw | P0 | planned | none | — | B22, B23 |
| `fortigate_rest` | FortiGate REST API, read only (interfaces, routes, VPN, policy metadata) | ngfw | P0 | planned | none | — | B28 |
| `github_readonly` | GitHub read-only (checks, SARIF) | code | P0 | planned | none | — | R06 |
| `identity_events` | AD / LDAP / SSO sign-in events | identity | P0 | planned | none | — | B08, R09 |
| `netflow` | NetFlow / IPFIX / sFlow | ndr | P0 | planned | none | — | B05, B12, S03, A08 |
| `opencti` | OpenCTI | threat_intel | P0 | planned | none | — | — |
| `panos_api` | Palo Alto PAN-OS / Panorama API | ngfw | P0 | planned | none | — | — |
| `prometheus` | Prometheus node metrics stored for agents (live queries already work under data_sources) | monitoring | P0 | planned | none | — | S05 |
| `san_array` | Storage and SAN (Lenovo DB610S, array API) | storage | P0 | planned | none | — | S07 |
| `sophos_api` | Sophos Firewall API | ngfw | P0 | planned | none | — | — |
| `vcenter` | VMware ESXi / vCenter, read only | virtualization | P0 | planned | none | — | S06 |
| `windows_events` | Windows Event Forwarding and Sysmon | edr | P0 | planned | none | — | B07 |
| `zabbix` | Zabbix 7.2 API stored for agents (readers already work under datacenter and data_sources) | monitoring | P0 | planned | none | — | — |
| `cctv_onvif` | CCTV / NVR health over ONVIF | datacenter | P1 | planned | none | — | S13 |
| `cloud_siem` | Sentinel, QRadar, Elastic Security, Cortex, CrowdStrike and other P1 platforms | siem | P1 | planned | none | — | — |
| `dlp_gateway` | DLP gateway | data | P1 | planned | none | — | B12 |
| `external_llm` | External model provider (explicit policy only) | ai | P1 | planned | none | — | — |
| `iac_scan` | IaC and container configuration scanners | code | P1 | planned | none | — | R08 |
| `mail_security` | Mail security gateway metadata | mail | P1 | planned | none | — | B09 |
| `ot_passive` | Passive OT / SCADA monitoring | ot | P1 | planned | none | — | B13 |
| `passive_dns` | Certificate and DNS metadata of owned domains | exposure | P1 | planned | none | — | R02 |
| `sandbox` | Isolated malware sandbox reports | malware | P1 | planned | none | — | B19 |
| `ticketing` | ServiceNow / Jira / TheHive / DFIR-IRIS | case | P1 | planned | none | — | — |
| `velociraptor` | Velociraptor approved collections | forensics | P1 | planned | none | — | B20 |
| `voice` | Local speech-to-text and text-to-speech | ai | P1 | planned | none | — | — |
| `waf_logs` | WAF / reverse proxy / API gateway logs | web | P1 | planned | none | — | B10 |
