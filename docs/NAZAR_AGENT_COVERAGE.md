# NAZAR agent coverage

Generated from `apps/api/sentinel_api/agent_registry.py` (the same source as `docs/agents/agent_registry.json`). Do not edit by hand.

**92 agents: 66 CONTRACT_TESTED, 26 PLANNED, 0 LIVE_VERIFIED.**

- `PLANNED` — the agent has a permanent ID and a manifest only. It cannot be started (`409 handler_not_built`) and is shown as `NOT_CONFIGURED`.
- `IMPLEMENTED` — handler code exists.
- `CONTRACT_TESTED` — the handler's judgement is covered by unit tests on synthetic rows, and its SQL by the live PostgreSQL suites on CI (`tests/test_command_center_live.py`, `tests/test_grc_live.py`).
- `LIVE_VERIFIED` — proven against a real customer source. **No agent has this status**: no device, credential or real traffic was available.

| Group | Agents | CONTRACT_TESTED | PLANNED |
|---|---|---|---|
| Blue Team (B01–B30) | 30 | 20 | 10 |
| System Monitoring (S01–S15) | 15 | 10 | 5 |
| Red Team (R01–R12) | 12 | 6 | 6 |
| AI Center (A01–A12) | 12 | 7 | 5 |
| Command (G01–G11) | 11 | 11 | 0 |
| Governance, Risk & Compliance (C01–C12) | 12 | 12 | 0 |

## Blue Team (B01–B30)

| ID | Agent | Status | Kind | Reads (module) | Connectors | Schedule | What it does / what it will reuse |
|---|---|---|---|---|---|---|---|
| B01 | SOC Watch Officer | CONTRACT_TESTED | sql | siem | firewall_events, syslog | 15 min | Watches the stream of attack events: counts by severity, the peak hour and how fresh the data is. |
| B02 | Alert Triage | CONTRACT_TESTED | rules | alerts | firewall_events, monitoring, datacenter | 15 min | Queues open alert groups by score, owner and deadline. |
| B03 | Log Normalization & Quality | CONTRACT_TESTED | sql | logs | syslog | 30 min | Measures syslog source quality: received, dropped, refused and silent sources. |
| B04 | SIEM Correlation | CONTRACT_TESTED | rules | siem, incidents | firewall_events | 30 min | Correlates normalized events into incident groups. |
| B05 | Network Threat Defense | CONTRACT_TESTED | rules | siem | plugin:suricata-eve, plugin:zeek-notice | 30 min | Finds anomalous sessions and lateral-movement indicators from Zeek/Suricata/NetFlow. |
| B06 | NGFW & IPS Analysis | CONTRACT_TESTED | sql | siem | firewall_events | 30 min | Breaks NGFW/IPS events down by category, action, signature and source address. |
| B07 | Endpoint XDR Analysis | CONTRACT_TESTED | rules | siem | plugin:wazuh-alerts, plugin:osquery-results | 30 min | Builds a timeline of suspicious processes and files from endpoint telemetry. |
| B08 | Identity & UEBA | PLANNED | statistical | siem | identity_events | manual | Detects unusual sign-ins and account risk from authentication events. |
| B09 | Email & Phishing Defense | PLANNED | hybrid | siem | mail_security | manual | Assesses phishing from mail metadata; mail content never goes to an outside AI. Reuse: `malware.py`. |
| B10 | Web/API Defense | PLANNED | rules | siem | waf_logs | manual | Finds injection and abuse signs in WAF and API gateway logs. |
| B11 | Cloud & Container Defense | PLANNED | rules | siem | plugin:guardduty, plugin:falco | manual | Analyses cloud audit and container runtime events. Reuse: `engine.py plugins`. |
| B12 | Data Loss & Exfiltration | PLANNED | statistical | siem | netflow, dlp_gateway | manual | Finds egress deviations from the baseline; never guesses what encrypted content holds. |
| B13 | IoT/OT/SCADA Defense | PLANNED | statistical | siem | ot_passive | manual | Watches OT devices passively only; active scanning is off by default. |
| B14 | Threat Intelligence | CONTRACT_TESTED | sql | siem | threat_feeds | 60 min | Checks how fresh the intelligence feeds are and matches attacker addresses against blocklists. |
| B15 | Threat Hunting | PLANNED | hybrid | siem | firewall_events, syslog | manual | Runs reproducible hunt hypotheses over permitted logs (read only). Reuse: `discover.py`, `nql.py`. |
| B16 | Incident Investigator | CONTRACT_TESTED | rules | incidents | — | 60 min | Builds a chronology and a root-cause hypothesis from alerts and evidence. |
| B17 | Attack Chain Builder | CONTRACT_TESTED | rules | incidents | — | 60 min | Builds an ATT&CK technique graph; observed and hypothesized edges apart. |
| B18 | Source & Attribution Analyst | CONTRACT_TESTED | rules | siem | firewall_events | 60 min | Gives the observed IP, VPN/proxy indicators and confidence; never names a person without proof. |
| B19 | Malware Triage Analyst | CONTRACT_TESTED | rules | siem | — | 60 min | Gives a family hypothesis and IOCs from hashes and static metadata; nothing is executed. |
| B20 | Digital Forensics | PLANNED | connector | incidents | velociraptor | manual | Approved evidence: hash, chain of custody and time-normalized facts. Reuse: `casework.py`. |
| B21 | Incident Response Planner | CONTRACT_TESTED | rules | incidents | — | 60 min | Proposes a containment, eradication and recovery plan; a proposal by default. |
| B22 | SOAR Workflow Operator | PLANNED | connector | automation | fortigate_control | manual | Executes an approved playbook with an approval token and verifies the result. Reuse: `automation.py`. |
| B23 | Containment Coordinator | PLANNED | rules | automation | fortigate_control | manual | Drafts a limited isolation/block plan with an expiry; writes only through the policy gate. |
| B24 | Recovery & Lessons Learned | CONTRACT_TESTED | rules | incidents, assets | — | 60 min | Validates recovery and gathers post-incident lessons. |
| B25 | Vulnerability Prioritization | CONTRACT_TESTED | sql | vulnerabilities | threat_feeds | 60 min | Queues open vulnerabilities by KEV, EPSS, severity and deadline. |
| B26 | Detection Engineering | CONTRACT_TESTED | rules | siem | — | 60 min | Prepares candidate rules, test fixtures and false-positive analysis; production only after approval. |
| B27 | Exposure & Inventory Risk | CONTRACT_TESTED | rules | assets | — | 60 min | Finds unknown services and orphan assets. |
| B28 | Security Configuration & Compliance | CONTRACT_TESTED | rules | redteam | — | 60 min | Reads configuration only and shows the gaps against CIS. |
| B29 | SOC Case & Shift Handover | CONTRACT_TESTED | sql | incidents | — | 60 min | Sums up open incidents, unowned work and stale cases for the shift. |
| B30 | DDoS & Availability Defense | CONTRACT_TESTED | statistical | siem, monitoring | firewall_events, monitoring | 15 min | Compares DoS/flood events with the 7-day baseline and lists unreachable devices. |

## System Monitoring (S01–S15)

| ID | Agent | Status | Kind | Reads (module) | Connectors | Schedule | What it does / what it will reuse |
|---|---|---|---|---|---|---|---|
| S01 | Asset Discovery & CMDB | CONTRACT_TESTED | sql | assets | monitoring, collector_agent | 60 min | Checks inventory quality: duplicate addresses, never-observed and simulated devices. |
| S02 | Network Topology & Dependencies | CONTRACT_TESTED | rules | topology, assets | — | 60 min | Builds topology and the dependency graph from LLDP/ARP/FDB. |
| S03 | Network Performance | PLANNED | statistical | monitoring | netflow | manual | Gives utilization, errors and a saturation forecast. Reuse: `forecast.py`. |
| S04 | VPN & Link Health | CONTRACT_TESTED | sql | monitoring, siem | firewall_events | 15 min | Tells the state of VPN tunnels and links from the logs; there is no automatic restart. |
| S05 | Server OS Health | PLANNED | connector | monitoring | prometheus | manual | Watches CPU, RAM, disk and service headroom. Reuse: `metrics.py`. |
| S06 | Virtualization Monitoring | PLANNED | connector | monitoring | vcenter, plugin:proxmox-vm | manual | Shows host/VM/storage alarms and resource contention. |
| S07 | Storage & SAN Monitoring | PLANNED | connector | monitoring | san_array | manual | Watches port, latency, disk and capacity risk. |
| S08 | Database & Search Reliability | CONTRACT_TESTED | sql | datasources | data_sources | 30 min | Watches the health of databases and search clusters. |
| S09 | Application & API SRE | CONTRACT_TESTED | sql | monitoring | monitoring | 30 min | Measures SLO, availability and latency of approved endpoints. |
| S10 | Backup & Disaster Recovery | CONTRACT_TESTED | rules | assets | — | 60 min | Shows backup coverage and RPO/RTO risk. |
| S11 | Data Center Power | CONTRACT_TESTED | sql | datacenter | datacenter | 15 min | UPS/PDU alarms: battery, load and mains (read only). |
| S12 | Environmental & Cooling | CONTRACT_TESTED | sql | datacenter | datacenter | 15 min | Temperature, humidity, leak and smoke alarms; no physical control. |
| S13 | CCTV/NVR & VC Health | PLANNED | connector | monitoring | cctv_onvif | manual | Watches camera and recording availability; video content is not read. |
| S14 | Capacity & SLA Analyst | CONTRACT_TESTED | rules | datacenter | datacenter | 60 min | Projects capacity and SLA from history, with uncertainty. |
| S15 | Observability Pipeline Health | CONTRACT_TESTED | rules | monitoring, logs, collectors | syslog, collector_agent, monitoring, datacenter | 15 min | Finds blind spots: silent sources, stopped collectors, failed jobs. |

## Red Team (R01–R12)

| ID | Agent | Status | Kind | Reads (module) | Connectors | Schedule | What it does / what it will reuse |
|---|---|---|---|---|---|---|---|
| R01 | Assessment Scope Manager | CONTRACT_TESTED | sql | redteam | — | 60 min | The state of authorizations: valid, expiring and expired. |
| R02 | Passive Attack Surface Analyst | PLANNED | connector | redteam | passive_dns | manual | Passively finds exposed assets of owned domains. |
| R03 | Asset Port & Service Assessment | CONTRACT_TESTED | rules | redteam | — | 60 min | Reads services and versions out of approved scanner results. |
| R04 | Web Application Audit | CONTRACT_TESTED | rules | redteam | — | 60 min | Gives passive OWASP findings with remediation. |
| R05 | API Security Audit | PLANNED | rules | redteam | — | manual | Finds authorization and rate-limit gaps from OpenAPI and settings. |
| R06 | Code Security SAST | PLANNED | rules | redteam | github_readonly | manual | Gives code-level risk from SARIF with file and line evidence. Reuse: `pentest_import.py`. |
| R07 | Dependency & SBOM Audit | PLANNED | rules | redteam | plugin:dependency-track | manual | Gives vulnerable dependencies and an upgrade plan from the SBOM. Reuse: `component_inventory.py`. |
| R08 | IaC & Container Config Audit | PLANNED | rules | redteam | iac_scan | manual | Finds Terraform/K8s/Compose misconfigurations. |
| R09 | Identity & Access Audit | PLANNED | rules | redteam | identity_events | manual | Finds excess and stale privileges (read only). Reuse: `iam.py`. |
| R10 | Security Control Validation | CONTRACT_TESTED | rules | siem | — | 60 min | Tests detection coverage with synthetic benign events. |
| R11 | Vulnerability Verification & Remediation | CONTRACT_TESTED | sql | vulnerabilities | — | 60 min | Shows duplicate, reappeared and overdue vulnerabilities. |
| R12 | Purple Team & Assessment Report | CONTRACT_TESTED | rules | redteam, vulnerabilities | — | 60 min | Joins assessment findings with Blue Team detection results. |

## AI Center (A01–A12)

| ID | Agent | Status | Kind | Reads (module) | Connectors | Schedule | What it does / what it will reuse |
|---|---|---|---|---|---|---|---|
| A01 | Model Registry & Router | CONTRACT_TESTED | sql | ai | ai_gateway | 60 min | Shows why a model was chosen and the local/external policy. |
| A02 | RAG Knowledge Curator | CONTRACT_TESTED | sql | knowledge | — | 60 min | Turns approved documents into hashed, versioned chunks. |
| A03 | Prompt & Skill Registry | PLANNED | rules | ai | — | manual | Versioned prompt templates and their test results. |
| A04 | AI Runtime Monitoring | CONTRACT_TESTED | sql | ai | ai_gateway | 30 min | Model requests: count, failures, latency and tokens. |
| A05 | AI Prompt Injection Defense | CONTRACT_TESTED | sql | ai_defense | ai_firewall | 30 min | Prompt injection and jailbreak events and what the firewall did. |
| A06 | AI Agent Behavior Monitor | CONTRACT_TESTED | rules | — | — | 15 min | Finds unexpected scope and repeated failures in agent actions. |
| A07 | AI Privacy & DLP | CONTRACT_TESTED | sql | ai_defense | ai_firewall | 30 min | Secret and personal-data leak events: blocked, redacted, allowed. |
| A08 | AI Threat Signal Analyst | PLANNED | hybrid | ai_defense | netflow | manual | Gives a hypothesis from automation signs; traffic alone cannot prove AI use. |
| A09 | AI Application Security Assessment | CONTRACT_TESTED | rules | ai_defense | ai_firewall | 60 min | Offline benign assessment against OWASP LLM risks. |
| A10 | Model Evaluation & Grounding | PLANNED | statistical | ai | — | manual | Measures accuracy, abstention and citation validity on a labeled set. |
| A11 | Model Resource & Cost Control | PLANNED | statistical | ai | ai_gateway | manual | Budget and queue advice from GPU/RAM/token quotas. Reuse: `ai.py`. |
| A12 | AI Supply Chain & Model Integrity | PLANNED | rules | ai | — | manual | Verifies model artifact checksums and licences before loading. |

## Command (G01–G11)

| ID | Agent | Status | Kind | Reads (module) | Connectors | Schedule | What it does / what it will reuse |
|---|---|---|---|---|---|---|---|
| G01 | Orchestrator & Scheduler | CONTRACT_TESTED | rules | — | — | 15 min | Runs the task queue and its states: retry, timeout, cancel. |
| G02 | Agent Registry & Health Manager | CONTRACT_TESTED | rules | — | — | 15 min | Sums up the agent registry and each agent’s real state. |
| G03 | Connector Lifecycle Engineer | CONTRACT_TESTED | rules | — | — | 15 min | Checks connector state and freshness; secrets are never shown. |
| G04 | Policy & Access Guardian | CONTRACT_TESTED | rules | — | — | 60 min | A deterministic allow/deny for proposed actions; no model can override it. |
| G05 | Evidence & Audit Custodian | CONTRACT_TESTED | rules | — | — | 60 min | Verifies the integrity of the audit chain. |
| G06 | QA / Independent Reviewer | CONTRACT_TESTED | rules | siem, monitoring | — | 30 min | Independently reviews agent outputs: facts without evidence, stale data, contradictions. |
| G07 | Risk & Business Impact Director | CONTRACT_TESTED | rules | assets, incidents, vulnerabilities | — | 60 min | An operational risk score from asset criticality and dependencies. |
| G08 | Approval & Change Coordinator | CONTRACT_TESTED | rules | — | — | 15 min | The time-bound human approval workflow: waiting, expired and decided plans. |
| G09 | Reporting & Notification Officer | CONTRACT_TESTED | rules | reports, settings | — | 60 min | Daily/weekly/monthly digests and opt-in notifications. |
| G10 | Knowledge & Feedback Manager | CONTRACT_TESTED | rules | alerts, incidents, ai_defense, vulnerabilities | — | 60 min | Keeps analyst corrections as labeled feedback. |
| G11 | AI SOC Director | CONTRACT_TESTED | rules | siem, alerts, incidents, vulnerabilities, monitoring, datacenter, ai_defense, logs, collectors | — | 60 min | A grounded briefing for the head: overall state, confirmed risks, what cannot be seen and proposals awaiting approval. |

## Governance, Risk & Compliance (C01–C12)

A sixth functional group inside the fifth direction (no sixth landing card). Every C agent reads what Nazar's own read-only
control engine recorded (`grc.py`, `grc_checks.py`); none reaches a device, and none can change a verdict. Their fixture tests are in
`tests/test_grc_agents.py`. See [NAZAR_CONTINUOUS_COMPLIANCE](NAZAR_CONTINUOUS_COMPLIANCE.md).

| ID | Agent | Status | Kind | Reads (module) | Connectors | Schedule | What it does / what it will reuse |
|---|---|---|---|---|---|---|---|
| C01 | Federated SOC Governance & Scope | CONTRACT_TESTED | rules | — | control_assessment | 60 min | The registry of attached SOCs and sites: who reports, who fell silent, whose onboarding is unfinished. |
| C02 | Security Requirements & Control Catalog | CONTRACT_TESTED | rules | — | control_assessment | 60 min | Control profiles: which version is in force, which waits for review or approval, whether the approval seal is intact. |
| C03 | Continuous Control Assessment | CONTRACT_TESTED | rules | — | control_assessment | 60 min | The standing of continuous assessment: how many controls were checked, passed, failed and remain unknown. |
| C04 | Secure Baseline & Configuration Drift | CONTRACT_TESTED | rules | — | control_assessment | 60 min | Secure configuration controls and drift: what passed before and fails now. |
| C05 | Identity Governance & Privilege Assurance | CONTRACT_TESTED | rules | — | control_assessment | 60 min | Identity controls: second factor, expired accounts, privilege reviews. |
| C06 | Data Governance & Privacy Assurance | CONTRACT_TESTED | rules | — | control_assessment | 60 min | Data and key controls: classification, encryption, certificate terms; for now on verified statements only. |
| C07 | SOC Operational & Detection Assurance | CONTRACT_TESTED | rules | — | control_assessment | 60 min | How the SOC works: log sources, detection rule tests, results on harmless samples, incident ownership. |
| C08 | Asset, Vulnerability & Patch Assurance | CONTRACT_TESTED | rules | — | control_assessment | 60 min | Asset and vulnerability controls: inventory, watch coverage, deadlines, exploited vulnerabilities. |
| C09 | Resilience, Backup & Physical Control Assurance | CONTRACT_TESTED | rules | — | control_assessment | 60 min | Resilience and physical controls: data centre alarms, restore tests, access reviews. |
| C10 | Supplier, Contract & Supply Chain Assurance | CONTRACT_TESTED | rules | — | control_assessment | 60 min | Supplier controls: assessment and contract requirements, on verified statements only. |
| C11 | Risk Treatment, Exceptions & CAPA | CONTRACT_TESTED | rules | — | control_assessment | 60 min | Corrective actions: open and overdue work, work without an owner, lapsed exceptions, recurrences. |
| C12 | Independent Compliance Audit & Reporting | CONTRACT_TESTED | rules | — | control_assessment | 60 min | The independent conclusion: what was checked, what was proven, what is unknown and what waits for a second person. |

## Why 26 agents are still PLANNED

A handler is written only where Nazar already stores records the agent can honestly read. These have none yet:

| Agents | What is missing |
|---|---|
| B08, R09 | No sign-in history or directory entitlements are stored (`identity_events` is a planned connector). |
| B09 | No mail-security telemetry (`mail_security` planned). |
| B10 | No WAF or API-gateway logs (`waf_logs` planned). |
| B11 | No cloud-audit or container-runtime events stored for it. |
| B12, S03, A08 | No flow records or interface counters (`netflow` planned). |
| B13 | No passive OT telemetry (`ot_passive` planned). |
| B15 | No stored hunts: hypotheses, runs and results are not recorded anywhere. |
| B20 | No forensic evidence source (`velociraptor` planned). |
| B22, B23 | They would change devices. Nothing in the Command Center executes; they stay planned by design until an approved executor exists. |
| S05 | CPU, memory and disk are queried live from Prometheus at request time and not stored. |
| S06 | Only VM names are imported; no host, VM or storage metrics (`vcenter` planned). |
| S07 | No storage-array telemetry (`san_array` planned). |
| S13 | No camera/NVR telemetry (`cctv_onvif` planned). |
| R02 | No passive DNS or certificate-transparency records. |
| R05 | No API specification or API security settings are stored. |
| R06, R08 | No code or IaC scan results (`github_readonly`, `iac_scan` planned). |
| R07 | No component/version table; Nazar's own SBOM is a file, not records. |
| A03 | Prompts are constants in code; there is no registry table with versions and test results. |
| A10 | No evaluation datasets or scores are stored. |
| A11 | No quota or budget table; GPU figures are read live and not stored. |
| A12 | No model artifact checksums or licences are stored. |

## What the newly built agents do not do

Several agents answer a narrower question than their name suggests, and say so in `missing_data` on every run:
B05 (no NetFlow), B07 (alerts, not a process tree; no Windows events), B17 (tagged techniques, sequence not observed),
B19 (static analysis only, no family guess), B24 and S10 (backup state as recorded in the device passport; no restore
test), B27 (ownerless devices; nothing is scanned), B28 (Nazar's own audit of an uploaded file, not a CIS benchmark),
S02 (the map people drew; no LLDP/ARP), S09 (reachability probes, not traces), S14 (data-centre projections only),
R03/R04/R10/R12 (read stored results of earlier authorised work; nothing is scanned), A09 (configuration and events;
no model evaluation), G09 (reports on what was sent; sends nothing).

