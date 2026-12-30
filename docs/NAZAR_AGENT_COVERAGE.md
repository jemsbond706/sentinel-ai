# NAZAR agent coverage

Generated from `apps/api/sentinel_api/agent_registry.py` (the same source as `docs/agents/agent_registry.json`). Do not edit by hand.

**92 agents: 38 CONTRACT_TESTED, 54 PLANNED, 0 LIVE_VERIFIED.**

- `PLANNED` — the agent has a permanent ID and a manifest only. It cannot be started (`409 handler_not_built`) and is shown as `NOT_CONFIGURED`.
- `IMPLEMENTED` — handler code exists.
- `CONTRACT_TESTED` — the handler's judgement is covered by unit tests on synthetic rows, and its SQL by the live PostgreSQL suites on CI (`tests/test_command_center_live.py`, `tests/test_grc_live.py`).
- `LIVE_VERIFIED` — proven against a real customer source. **No agent has this status**: no device, credential or real traffic was available.

| Group | Agents | CONTRACT_TESTED | PLANNED |
|---|---|---|---|
| Blue Team (B01–B30) | 30 | 8 | 22 |
| System Monitoring (S01–S15) | 15 | 5 | 10 |
| Red Team (R01–R12) | 12 | 2 | 10 |
| AI Center (A01–A12) | 12 | 3 | 9 |
| Command (G01–G11) | 11 | 8 | 3 |
| Governance, Risk & Compliance (C01–C12) | 12 | 12 | 0 |

## Blue Team (B01–B30)

| ID | Agent | Status | Kind | Reads (module) | Connectors | Schedule | What it does / what it will reuse |
|---|---|---|---|---|---|---|---|
| B01 | SOC Watch Officer | CONTRACT_TESTED | sql | siem | firewall_events, syslog | 15 min | Watches the stream of attack events: counts by severity, the peak hour and how fresh the data is. |
| B02 | Alert Triage | CONTRACT_TESTED | rules | alerts | firewall_events, monitoring, datacenter | 15 min | Queues open alert groups by score, owner and deadline. |
| B03 | Log Normalization & Quality | CONTRACT_TESTED | sql | logs | syslog | 30 min | Measures syslog source quality: received, dropped, refused and silent sources. |
| B04 | SIEM Correlation | PLANNED | rules | siem | firewall_events | manual | Correlates normalized events into incident groups. Reuse: `autopilot.correlate`, `sigma.py`. |
| B05 | Network Threat Defense | PLANNED | hybrid | siem | netflow, plugin:zeek-notice, plugin:suricata-eve | manual | Finds anomalous sessions and lateral-movement indicators from Zeek/Suricata/NetFlow. Reuse: `engine.py plugins`. |
| B06 | NGFW & IPS Analysis | CONTRACT_TESTED | sql | siem | firewall_events | 30 min | Breaks NGFW/IPS events down by category, action, signature and source address. |
| B07 | Endpoint XDR Analysis | PLANNED | hybrid | siem | plugin:wazuh-alerts, plugin:osquery-results, windows_events | manual | Builds a timeline of suspicious processes and files from endpoint telemetry. Reuse: `engine.py plugins`. |
| B08 | Identity & UEBA | PLANNED | statistical | siem | identity_events | manual | Detects unusual sign-ins and account risk from authentication events. |
| B09 | Email & Phishing Defense | PLANNED | hybrid | siem | mail_security | manual | Assesses phishing from mail metadata; mail content never goes to an outside AI. Reuse: `malware.py`. |
| B10 | Web/API Defense | PLANNED | rules | siem | waf_logs | manual | Finds injection and abuse signs in WAF and API gateway logs. |
| B11 | Cloud & Container Defense | PLANNED | rules | siem | plugin:guardduty, plugin:falco | manual | Analyses cloud audit and container runtime events. Reuse: `engine.py plugins`. |
| B12 | Data Loss & Exfiltration | PLANNED | statistical | siem | netflow, dlp_gateway | manual | Finds egress deviations from the baseline; never guesses what encrypted content holds. |
| B13 | IoT/OT/SCADA Defense | PLANNED | statistical | siem | ot_passive | manual | Watches OT devices passively only; active scanning is off by default. |
| B14 | Threat Intelligence | CONTRACT_TESTED | sql | siem | threat_feeds | 60 min | Checks how fresh the intelligence feeds are and matches attacker addresses against blocklists. |
| B15 | Threat Hunting | PLANNED | hybrid | siem | firewall_events, syslog | manual | Runs reproducible hunt hypotheses over permitted logs (read only). Reuse: `discover.py`, `nql.py`. |
| B16 | Incident Investigator | PLANNED | hybrid | incidents | firewall_events | manual | Builds a chronology and a root-cause hypothesis from alerts and evidence. Reuse: `investigate.py`. |
| B17 | Attack Chain Builder | PLANNED | rules | siem | firewall_events | manual | Builds an ATT&CK technique graph; observed and hypothesized edges apart. Reuse: `defense.py`. |
| B18 | Source & Attribution Analyst | PLANNED | rules | siem | firewall_events, threat_feeds | manual | Gives the observed IP, VPN/proxy indicators and confidence; never names a person without proof. Reuse: `threat_map.py`, `geoip.py`. |
| B19 | Malware Triage Analyst | PLANNED | hybrid | siem | sandbox | manual | Gives a family hypothesis and IOCs from hashes and static metadata; nothing is executed. Reuse: `malware.py`, `file_intel.py`. |
| B20 | Digital Forensics | PLANNED | connector | incidents | velociraptor | manual | Approved evidence: hash, chain of custody and time-normalized facts. Reuse: `casework.py`. |
| B21 | Incident Response Planner | PLANNED | rules | incidents | firewall_events | manual | Proposes a containment, eradication and recovery plan; a proposal by default. Reuse: `playbooks.py`. |
| B22 | SOAR Workflow Operator | PLANNED | connector | automation | fortigate_control | manual | Executes an approved playbook with an approval token and verifies the result. Reuse: `automation.py`. |
| B23 | Containment Coordinator | PLANNED | rules | automation | fortigate_control | manual | Drafts a limited isolation/block plan with an expiry; writes only through the policy gate. |
| B24 | Recovery & Lessons Learned | PLANNED | rules | incidents | backup_jobs | manual | Validates recovery and gathers post-incident lessons. Reuse: `casework.py`. |
| B25 | Vulnerability Prioritization | CONTRACT_TESTED | sql | vulnerabilities | threat_feeds | 60 min | Queues open vulnerabilities by KEV, EPSS, severity and deadline. |
| B26 | Detection Engineering | PLANNED | hybrid | siem | firewall_events | manual | Prepares candidate rules, test fixtures and false-positive analysis; production only after approval. Reuse: `rule_center.py`, `detections.py`. |
| B27 | Exposure & Inventory Risk | PLANNED | rules | assets | plugin:netbox | manual | Finds unknown services and orphan assets. Reuse: `passport.py`, `coverage.py`. |
| B28 | Security Configuration & Compliance | PLANNED | rules | redteam | fortigate_rest | manual | Reads configuration only and shows the gaps against CIS. Reuse: `control_audit.py`. |
| B29 | SOC Case & Shift Handover | CONTRACT_TESTED | sql | incidents | — | 60 min | Sums up open incidents, unowned work and stale cases for the shift. |
| B30 | DDoS & Availability Defense | CONTRACT_TESTED | statistical | monitoring, siem | firewall_events, monitoring | 15 min | Compares DoS/flood events with the 7-day baseline and lists unreachable devices. |

## System Monitoring (S01–S15)

| ID | Agent | Status | Kind | Reads (module) | Connectors | Schedule | What it does / what it will reuse |
|---|---|---|---|---|---|---|---|
| S01 | Asset Discovery & CMDB | CONTRACT_TESTED | sql | assets | monitoring, collector_agent | 60 min | Checks inventory quality: duplicate addresses, never-observed and simulated devices. |
| S02 | Network Topology & Dependencies | PLANNED | connector | topology | collector_agent | manual | Builds topology and the dependency graph from LLDP/ARP/FDB. Reuse: `topology.py`, `twin.py`. |
| S03 | Network Performance | PLANNED | statistical | monitoring | netflow | manual | Gives utilization, errors and a saturation forecast. Reuse: `forecast.py`. |
| S04 | VPN & Link Health | CONTRACT_TESTED | sql | monitoring, siem | firewall_events | 15 min | Tells the state of VPN tunnels and links from the logs; there is no automatic restart. |
| S05 | Server OS Health | PLANNED | connector | monitoring | prometheus | manual | Watches CPU, RAM, disk and service headroom. Reuse: `metrics.py`. |
| S06 | Virtualization Monitoring | PLANNED | connector | monitoring | vcenter, plugin:proxmox-vm | manual | Shows host/VM/storage alarms and resource contention. |
| S07 | Storage & SAN Monitoring | PLANNED | connector | monitoring | san_array | manual | Watches port, latency, disk and capacity risk. |
| S08 | Database & Search Reliability | PLANNED | connector | datasources | data_sources | manual | Watches the health of databases and search clusters. Reuse: `sources.py`, `drivers.py`. |
| S09 | Application & API SRE | PLANNED | statistical | monitoring | monitoring | manual | Measures SLO, availability and latency of approved endpoints. Reuse: `monitoring.py`. |
| S10 | Backup & Disaster Recovery | PLANNED | connector | monitoring | backup_jobs | manual | Shows backup coverage and RPO/RTO risk. Reuse: `healing.py`. |
| S11 | Data Center Power | CONTRACT_TESTED | sql | datacenter | datacenter | 15 min | UPS/PDU alarms: battery, load and mains (read only). |
| S12 | Environmental & Cooling | CONTRACT_TESTED | sql | datacenter | datacenter | 15 min | Temperature, humidity, leak and smoke alarms; no physical control. |
| S13 | CCTV/NVR & VC Health | PLANNED | connector | monitoring | cctv_onvif | manual | Watches camera and recording availability; video content is not read. |
| S14 | Capacity & SLA Analyst | PLANNED | statistical | monitoring | monitoring | manual | Projects capacity and SLA from history, with uncertainty. Reuse: `forecast.py`. |
| S15 | Observability Pipeline Health | CONTRACT_TESTED | rules | collectors, logs, monitoring | syslog, collector_agent, monitoring, datacenter | 15 min | Finds blind spots: silent sources, stopped collectors, failed jobs. |

## Red Team (R01–R12)

| ID | Agent | Status | Kind | Reads (module) | Connectors | Schedule | What it does / what it will reuse |
|---|---|---|---|---|---|---|---|
| R01 | Assessment Scope Manager | CONTRACT_TESTED | sql | redteam | — | 60 min | The state of authorizations: valid, expiring and expired. |
| R02 | Passive Attack Surface Analyst | PLANNED | connector | redteam | passive_dns | manual | Passively finds exposed assets of owned domains. |
| R03 | Asset Port & Service Assessment | PLANNED | rules | redteam | — | manual | Reads services and versions out of approved scanner results. Reuse: `lab_imports.py`. |
| R04 | Web Application Audit | PLANNED | rules | redteam | — | manual | Gives passive OWASP findings with remediation. Reuse: `webscan.py`. |
| R05 | API Security Audit | PLANNED | rules | redteam | — | manual | Finds authorization and rate-limit gaps from OpenAPI and settings. |
| R06 | Code Security SAST | PLANNED | rules | redteam | github_readonly | manual | Gives code-level risk from SARIF with file and line evidence. Reuse: `pentest_import.py`. |
| R07 | Dependency & SBOM Audit | PLANNED | rules | redteam | plugin:dependency-track | manual | Gives vulnerable dependencies and an upgrade plan from the SBOM. Reuse: `component_inventory.py`. |
| R08 | IaC & Container Config Audit | PLANNED | rules | redteam | iac_scan | manual | Finds Terraform/K8s/Compose misconfigurations. |
| R09 | Identity & Access Audit | PLANNED | rules | redteam | identity_events | manual | Finds excess and stale privileges (read only). Reuse: `iam.py`. |
| R10 | Security Control Validation | PLANNED | rules | siem | — | manual | Tests detection coverage with synthetic benign events. Reuse: `purple_lab.py`. |
| R11 | Vulnerability Verification & Remediation | CONTRACT_TESTED | sql | vulnerabilities | — | 60 min | Shows duplicate, reappeared and overdue vulnerabilities. |
| R12 | Purple Team & Assessment Report | PLANNED | rules | redteam | — | manual | Joins assessment findings with Blue Team detection results. Reuse: `purple.py`. |

## AI Center (A01–A12)

| ID | Agent | Status | Kind | Reads (module) | Connectors | Schedule | What it does / what it will reuse |
|---|---|---|---|---|---|---|---|
| A01 | Model Registry & Router | PLANNED | rules | ai | ai_gateway | manual | Shows why a model was chosen and the local/external policy. Reuse: `ai.py`. |
| A02 | RAG Knowledge Curator | PLANNED | hybrid | knowledge | ai_gateway | manual | Turns approved documents into hashed, versioned chunks. Reuse: `knowledge.py`, `rag.py`. |
| A03 | Prompt & Skill Registry | PLANNED | rules | ai | — | manual | Versioned prompt templates and their test results. |
| A04 | AI Runtime Monitoring | CONTRACT_TESTED | sql | ai | ai_gateway | 30 min | Model requests: count, failures, latency and tokens. |
| A05 | AI Prompt Injection Defense | CONTRACT_TESTED | sql | ai_defense | ai_firewall | 30 min | Prompt injection and jailbreak events and what the firewall did. |
| A06 | AI Agent Behavior Monitor | PLANNED | rules | ai_defense | — | manual | Finds unexpected scope and repeated failures in agent actions. |
| A07 | AI Privacy & DLP | CONTRACT_TESTED | sql | ai_defense | ai_firewall | 30 min | Secret and personal-data leak events: blocked, redacted, allowed. |
| A08 | AI Threat Signal Analyst | PLANNED | hybrid | ai_defense | netflow | manual | Gives a hypothesis from automation signs; traffic alone cannot prove AI use. |
| A09 | AI Application Security Assessment | PLANNED | rules | ai_defense | — | manual | Offline benign assessment against OWASP LLM risks. |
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
| G06 | QA / Independent Reviewer | CONTRACT_TESTED | rules | monitoring, siem | — | 30 min | Independently reviews agent outputs: facts without evidence, stale data, contradictions. |
| G07 | Risk & Business Impact Director | PLANNED | rules | — | — | manual | An operational risk score from asset criticality and dependencies. Reuse: `priority.py`, `twin.py`. |
| G08 | Approval & Change Coordinator | CONTRACT_TESTED | rules | — | — | 15 min | The time-bound human approval workflow: waiting, expired and decided plans. |
| G09 | Reporting & Notification Officer | PLANNED | rules | — | telegram, mail | manual | Daily/weekly/monthly digests and opt-in notifications. Reuse: `briefing.py`, `documents.py`. |
| G10 | Knowledge & Feedback Manager | PLANNED | rules | — | — | manual | Keeps analyst corrections as labeled feedback. Reuse: `casework.py`. |
| G11 | AI SOC Director | CONTRACT_TESTED | rules | ai_defense, alerts, collectors, datacenter, incidents, logs, monitoring, siem, vulnerabilities | — | 60 min | A grounded briefing for the head: overall state, confirmed risks, what cannot be seen and proposals awaiting approval. |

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
