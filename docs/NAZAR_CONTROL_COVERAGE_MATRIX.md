# NAZAR control coverage matrix

Generated from `apps/api/sentinel_api/grc_profiles/nazar-baseline-demo.json` and `grc_checks.CHECKS`. Do not edit by hand.

**The DEMO baseline: 33 controls over 26 of 26 domains — 15 automated (Nazar measures them from its own records), 18 manual (a person states, another verifies).**

A domain with only manual controls is **not automated**: until a verified statement exists it reads `MANUAL_REVIEW_REQUIRED`, never passed.
References are identifiers only, an indicative crosswalk for the owner to verify. Status of every check: `CONTRACT_TESTED` (fixtures in
`tests/test_grc_checks.py`, SQL on CI in `tests/test_grc_live.py` where the test builds data for it); none is verified on a real site.

| # | Domain | Area agent | Control | Method | Built-in check | Level | Severity | References |
|---|---|---|---|---|---|---|---|---|
| 1 | Asset inventory | C08 | `AST-01` Every device belongs to a unit | AUTOMATED | `asset_assignment` | root | medium | NIST CSF 2.0: ID.AM; CIS Controls v8.1: 1 |
| 1 | Asset inventory | C08 | `AST-02` Every device is watched and the watch is fresh | AUTOMATED | `monitoring_coverage` | unit | high | NIST CSF 2.0: DE.CM; CIS Controls v8.1: 1 |
| 2 | Software inventory | C08 | `SWI-01` Installed software is inventoried and unauthorised software is reviewed | MANUAL | — | unit | medium | NIST CSF 2.0: ID.AM; CIS Controls v8.1: 2 |
| 3 | Identity and rights | C05 | `IAM-01` Nazar administrators sign in with a second factor | AUTOMATED | `admin_second_factor` | root | critical | NIST CSF 2.0: PR.AA; CIS Controls v8.1: 6 |
| 3 | Identity and rights | C05 | `IAM-02` Accounts past their end date are disabled | AUTOMATED | `expired_accounts` | root | high | NIST CSF 2.0: PR.AA; CIS Controls v8.1: 5 |
| 3 | Identity and rights | C05 | `IAM-03` Privileged rights are reviewed periodically (joiner, mover, leaver) | MANUAL | — | unit | high | NIST CSF 2.0: PR.AA; CIS Controls v8.1: 6 |
| 4 | Password and authentication policy | C05 | `AUT-01` Password and session policy matches the approved baseline | MANUAL | — | unit | high | NIST CSF 2.0: PR.AA; CIS Controls v8.1: 5 |
| 5 | Network segmentation | C04 | `NET-01` Network segmentation and management isolation were reviewed | MANUAL | — | unit | high | NIST CSF 2.0: PR.IR; CIS Controls v8.1: 12 |
| 6 | Firewall / NGFW | C04 | `FWL-01` Each firewall's configuration was audited and is sound | AUTOMATED | `firewall_configuration` | unit | high | NIST CSF 2.0: PR.PS; CIS Controls v8.1: 4 |
| 7 | IDS / IPS / NDR | C07 | `IDS-01` Detection was tried on harmless samples and it saw them | AUTOMATED | `detection_replays` | root | high | NIST CSF 2.0: DE.AE; CIS Controls v8.1: 13 |
| 7 | IDS / IPS / NDR | C07 | `IDS-02` Every active detection rule passed its own test | AUTOMATED | `detection_rules_tested` | root | medium | NIST CSF 2.0: DE.CM; CIS Controls v8.1: 13 |
| 8 | Endpoint protection | C07 | `EPP-01` Endpoint protection covers every workstation and server | MANUAL | — | unit | high | NIST CSF 2.0: PR.PS; CIS Controls v8.1: 10 |
| 9 | OS and hardening | C04 | `HRD-01` The continuous assessment holds no open critical finding | AUTOMATED | `hardening_findings` | root | high | NIST CSF 2.0: PR.PS; CIS Controls v8.1: 4 |
| 10 | Vulnerability and patch | C08 | `VUL-01` Vulnerabilities are closed by their dates | AUTOMATED | `vulnerability_deadlines` | unit | high | NIST CSF 2.0: ID.RA; CIS Controls v8.1: 7 |
| 10 | Vulnerability and patch | C08 | `VUL-02` Nothing open that is known to be exploited | AUTOMATED | `exploited_vulnerabilities` | unit | critical | NIST CSF 2.0: ID.RA; CIS Controls v8.1: 7 |
| 11 | Web, API and applications | C04 | `APP-01` Web application and API security was checked with the owner's approval | MANUAL | — | unit | medium | NIST CSF 2.0: PR.PS; CIS Controls v8.1: 16 |
| 12 | Data security | C06 | `DAT-01` Data is classified and the encryption policy for storage and transport is applied | MANUAL | — | unit | high | NIST CSF 2.0: PR.DS; CIS Controls v8.1: 3 |
| 13 | Keys and certificates | C06 | `KEY-01` Certificate expiry and key rotation are tracked | MANUAL | — | unit | high | NIST CSF 2.0: PR.DS; CIS Controls v8.1: 3 |
| 14 | Logging and audit | C07 | `LOG-01` Every log source still sends | AUTOMATED | `log_sources` | root | high | NIST CSF 2.0: DE.CM; CIS Controls v8.1: 8 |
| 15 | Incident response | C07 | `INC-01` A serious incident has an owner | AUTOMATED | `incident_ownership` | unit | high | NIST CSF 2.0: RS.MA; CIS Controls v8.1: 17 |
| 16 | Business continuity | C09 | `BCP-01` A restore from backup was tested and documented | MANUAL | — | unit | high | NIST CSF 2.0: RC.RP; CIS Controls v8.1: 11 |
| 17 | Data centre and physical security | C09 | `DCP-01` No critical data centre alarm is left unattended | AUTOMATED | `datacenter_alarms` | root | critical | NIST CSF 2.0: PR.IR; CIS Controls v8.1: 12 |
| 17 | Data centre and physical security | C09 | `DCP-02` Physical access rights are reviewed periodically | MANUAL | — | unit | high | NIST CSF 2.0: PR.AA |
| 18 | Cloud and virtualisation | C04 | `CLD-01` Cloud and virtualisation configuration was reviewed | MANUAL | — | unit | medium | NIST CSF 2.0: PR.PS |
| 19 | IoT / OT and video conferencing | C04 | `IOT-01` IoT/OT and video-conference devices are inventoried and segmented | MANUAL | — | unit | medium | NIST CSF 2.0: ID.AM; CIS Controls v8.1: 1 |
| 20 | Supply chain | C10 | `SUP-01` Suppliers are assessed and contracts carry security requirements | MANUAL | — | unit | medium | NIST CSF 2.0: GV.SC; CIS Controls v8.1: 15 |
| 21 | AI security | C07 | `AIS-01` The data scope and egress policy of AI models and agents were reviewed | MANUAL | — | root | medium | NIST CSF 2.0: GV.RM |
| 22 | People and processes | C03, C12 | `PPL-01` Staff completed security awareness training | MANUAL | — | unit | medium | NIST CSF 2.0: PR.AT; CIS Controls v8.1: 14 |
| 23 | Risk and governance | C03, C12 | `GOV-01` The security policy is approved and has an owner | MANUAL | — | root | high | NIST CSF 2.0: GV.PO |
| 24 | Third-party remote access and VPN | C05 | `RMT-01` Third-party remote access stays within its approved scope and term | MANUAL | — | unit | high | NIST CSF 2.0: PR.AA; CIS Controls v8.1: 6 |
| 25 | DevSecOps and change management | C04 | `CHG-01` Configuration changes go through a ticket, an approval and a rollback plan | MANUAL | — | unit | medium | NIST CSF 2.0: PR.PS |
| 26 | Nazar / SOC's own security | C03, C12 | `NZR-01` The command centre's own audit log is whole | AUTOMATED | `audit_chain` | root | critical | NIST CSF 2.0: PR.PS; CIS Controls v8.1: 8 |
| 26 | Nazar / SOC's own security | C03, C12 | `NZR-02` Nazar's scheduled jobs finish without failure | AUTOMATED | `scheduler_health` | root | medium | NIST CSF 2.0: DE.CM |

## Built-in checks

| Check | What it reads | Where it can be assigned | Parameters (default, min–max) |
|---|---|---|---|
| `asset_assignment` | Devices assigned to units | organization | — |
| `monitoring_coverage` | Monitoring coverage and freshness | organization, unit | max_age_minutes: 60 (5–10080) |
| `vulnerability_deadlines` | Vulnerability deadlines | organization, unit | grace_days: 0 (0–90) |
| `exploited_vulnerabilities` | Open exploited vulnerabilities | organization, unit | — |
| `incident_ownership` | Ownership of serious incidents | organization, unit | max_hours: 4 (1–720), lookback_days: 90 (1–365) |
| `admin_second_factor` | Administrators' second factor | organization | — |
| `expired_accounts` | Expired accounts | organization | — |
| `audit_chain` | Integrity of the audit chain | organization | — |
| `scheduler_health` | Scheduled jobs finishing | organization | hours: 24 (1–168) |
| `log_sources` | Log sources sending | organization | max_age_minutes: 60 (5–10080) |
| `datacenter_alarms` | Unattended critical data centre alarms | organization | max_hours: 4 (1–168) |
| `detection_rules_tested` | Detection rules tested | organization | — |
| `firewall_configuration` | Firewall configuration audit | organization, unit | max_age_days: 90 (1–365) |
| `hardening_findings` | Critical findings of the continuous assessment | organization | — |
| `detection_replays` | Detection replays on harmless samples | organization | max_age_days: 30 (1–365) |

A check assigned to a unit reads only the devices of the part of the organization that unit is tied to; a unit tied to none answers `UNKNOWN` (`scope_not_mapped`).
