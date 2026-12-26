# Purple Team Labs, Detection Engineering Center, IOC catalogue and AI File Intelligence

Status: **implemented, tested on synthetic data only.** Nothing here has been verified against a live Wazuh manager,
a live Suricata sensor or a real Windows host. Labels in the product follow the same rule (see "Integration status").

## What it is

| Area | Where | API |
| --- | --- | --- |
| Purple Team Labs (overview, topology, scenario library, replay, scorecard, timeline, ATT&CK coverage, retest, reports, Red→Blue hand-off) | Blue Team › Detect › *Purple Team Labs*; Red Team › Scope › *Purple Team Labs* | `/purple-lab` |
| Detection Engineering Center (Sigma, YARA, Wazuh XML, Suricata, Nazar correlation) | Blue Team › Detect › *Detection Engineering Center* | `/rule-center` |
| IOC catalogue with STIX 2.1 | Blue Team › Detect › *IOC catalogue* | `/ioc-catalog` |
| AI File Intelligence | the existing malware report (`/malware/{id}`) | `/malware/analyze` |

The existing Red Team *Lab* (`/lab`), *Purple Intelligence* (`/purple`) and *Detection Rules* (`/detections`) are unchanged.

## Safety rules the code keeps

- **No attack is automated.** A replay reads prepared, harmless records (`apps/api/sentinel_api/purple/*.json`) and runs
  them through rules in memory. No packet is sent, no program is started, no lab machine is contacted.
- **No sensor is changed.** Publishing a rule only marks it published in Nazar. A Wazuh or Suricata file is downloaded
  and installed by an administrator by hand, on the isolated lab host.
- **Two people and a regression.** A rule is published only when a person other than the author of the current version
  approves it, and only after the regression on the lab scenarios passed for that version. Any edit returns it to draft.
  Rules drafted by the assistant follow the same path and are stored with origin `ai`.
- **Imports only.** Nmap XML, MITRE Caldera reports and Metasploit `db_export` XML are read once. Nazar never starts
  these tools. Commands in a Caldera report are kept only as SHA-256 and length.
- **Three kinds of statement.** *Indicator* (a record says it happened), *detection* (a rule matched offline) and
  *confirmed* (a live sensor alert). Offline replays and static file analysis never produce *confirmed*. File
  Intelligence says what a file **could** do; it never says data was sent.
- **Synthetic stays synthetic.** Runs, imports and IOCs from exercises are marked; lab figures never enter real statistics.
- **Untrusted input.** XML with entities or an internal DOCTYPE is refused; line, record and body sizes are limited;
  YARA conditions are evaluated by a small parser, never `eval`; regular expressions go through the existing safe regex check.
- **No external calls.** No IOC lookup, no file upload to a third party. VirusTotal stays off unless asked per file, as before.

## Lab topology (VMware, isolated)

| Host | Role | OS | Address | What runs there |
| --- | --- | --- | --- | --- |
| lab-red-01 | Red Team | — | 198.51.100.23 | exercise source identifier only; Nazar generates no traffic from it |
| lab-web-01 | target | Ubuntu Server 24.04 LTS | 192.0.2.10 | apache2 2.4, auditd 3.1 (`infra/lab/auditd/nazar-lab.rules`), Wazuh agent |
| lab-ids-01 | NIDS | Ubuntu Server 24.04 LTS | 192.0.2.5 | Suricata 7.0 on a mirrored port, EVE JSON |
| lab-wazuh-01 | SIEM | Ubuntu Server 24.04 LTS | 192.0.2.6 | Wazuh manager 4.x |
| lab-win-01 | Windows workstation | Windows 11 | 192.0.2.30 | Sysmon 15 (separate fixtures in this release) |
| lab-client-01 | benign user | — | 192.0.2.50 | normal browsing, used for negative samples |

Addresses are documentation ranges (RFC 5737). Use a VMware *host-only* or *LAN segment* network with no route to the
internet or the production network. Take a snapshot before every exercise. The Nazar collector reads files exported
from the lab; it is not a member of the lab network.

Sysmon events are Windows events: Nazar labels them `platform: windows` and never attributes them to the Ubuntu server.

## Scenario 1: Suspicious Web Server Activity

Fixture: `apps/api/sentinel_api/purple/suspicious-web-server.json`; the same records and rules are in `infra/lab/`
for copying to the lab (a unit test keeps both identical).

| Stage | Objective | ATT&CK | Time (UTC, 2026-12-01) | Telemetry | Expected alert |
| --- | --- | --- | --- | --- | --- |
| 1. Recon | the web server is probed by a scanner user agent | T1595.002 | 09:00–09:04 | Suricata EVE http/flow/dns | Suricata sid 1000101, Sigma *scanner UA* |
| 2. Execution / initial access | a shell is started by `www-data` (euid 33) | T1059.004 (+T1190) | 09:10–09:12 | auditd SYSCALL/EXECVE/CWD, Suricata http | Wazuh 100201 (level 10), Suricata 1000102 |
| 3. Persistence | a file is written to `/etc/cron.d/` by `www-data` | T1053.003 | 09:15–09:16 | auditd SYSCALL/PATH | Wazuh 100202 (level 12), Sigma *cron write* |

A benign `dpkg` write to `/etc/cron.daily` is the intended false positive of the Sigma cron rule. The correlation rule
`nazar/web-chain.json` links the three stages within one hour. The "malicious" command is `id; echo NAZAR-LAB-MARKER`.

Offline result with all rules: TP 9, FP 1, FN 0, TN 7, precision 0.9, recall 1.0, stage coverage 3/3, MTTD 6.3 s.
Replaying without auditd misses stage 3: the checklist names the missing log source and the retest reports `regressed`.

## Confirming the offline result with the real tools (isolated lab host only)

The commands use local files and a temporary directory; none of them contacts another system.

```bash
mkdir -p /tmp/nazar-lab && cd /tmp/nazar-lab   # copy infra/lab here

# Sigma (sigma-cli 1.x): syntax and, if a backend plugin is installed, conversion
sigma check rules/sigma/
sigma plugin install splunk        # once; optional
sigma convert -t splunk -p <pipeline> rules/sigma/nazar_lab_scanner_ua.yml   # pick the pipeline of your log source

# Suricata 7: test the rules, then replay a pcap recorded in the lab (no live interface)
sudo suricata -T -c /etc/suricata/suricata.yaml -S rules/suricata/local.rules -l /tmp/nazar-lab/suricata
sudo suricata -c /etc/suricata/suricata.yaml -S rules/suricata/local.rules -r /tmp/nazar-lab/exercise.pcap -l /tmp/nazar-lab/suricata -k none

# Wazuh 4.x: a separate rules file, a configuration test, then the fixture lines one by one
sudo cp rules/wazuh/local_rules.xml /var/ossec/etc/rules/nazar_lab_rules.xml
sudo /var/ossec/bin/wazuh-analysisd -t
sudo /var/ossec/bin/wazuh-logtest          # paste lines of fixtures/suspicious-web-server/audit.log

# auditd on lab-web-01 (records only, blocks nothing)
sudo cp auditd/nazar-lab.rules /etc/audit/rules.d/ && sudo augenrules --load
```

Wazuh custom rule IDs are kept in 100000–120000 and Suricata local SIDs in 1000000–1999999.

## Normalized event

Every source becomes the same shape (`apps/api/sentinel_api/telemetry.py`): `event_id`, `exercise_id`,
`organization_id`, `branch_id`, `event_origin`, `source_timestamp`, `ingestion_timestamp`, `src_ip`, `dest_ip`,
`dest_port`, `protocol`, `process_name`, `cmdline`, `file_hash`, `rule_id`, `severity`, `evidence_id`, `synthetic`,
and `data_state` = `synthetic` | `real` | `stale` | `unknown`. Source-specific fields keep their names
(`http.user_agent`, `audit.key`, `audit.euid`, `audit.file.name`, `tls.sni`, `dns.rrname`, Sysmon `image`, `target_object`...).

- Suricata EVE: alert, flow, dns, http, tls.
- Wazuh alerts: alert id, rule id/level, agent, decoder, MITRE, reference to the original event.
- auditd: SYSCALL, EXECVE (hex arguments decoded), PATH, CWD, PROCTITLE, grouped by `(node, time, serial)`.
- Sysmon: events 1, 3, 11, 13 from XML (no DTD) or JSON.

## Scorecard

TP, FP, FN, TN, precision, recall, stage coverage, MTTD, severity match, evidence completeness, telemetry availability,
rule validation and retest result. A value without enough data is `N/A`, never zero. Every scorecard has `basis: synthetic`.
Retest: lost detection → `regressed`; gained detection → `improved`, or `mixed` if it also added a false positive.

When a stage has no alert the checklist covers: log source, collector/agent, timestamp/time zone, decoder, field
mapping, rule loaded, rule syntax, filtering, sensor coverage, replay result.

## Integration status

| Item | Status |
| --- | --- |
| Suricata EVE, Wazuh alerts, auditd, Sysmon readers | Tested synthetic |
| Sigma offline evaluator, YARA subset, correlation | Tested synthetic |
| Sigma conversion to Splunk/Elastic/OpenSearch | Pending (sigma-cli on the lab host; shown as *not converted*) |
| Wazuh XML and Suricata rules over normalized events | Real verification required (offline subset of the languages) |
| Nmap, Caldera, Metasploit report import | Tested synthetic |
| Live Wazuh API, live Suricata control | Unavailable by design |
| External threat-intel lookups | Unavailable (off by default) |

## Roles

| Action | Permission |
| --- | --- |
| Read lab, rules, IOCs | `siem:view` |
| Replay, run a regression, validate | `siem:execute` |
| Write rules, save assistant drafts | `automation:configure` |
| Approve and publish | `automation:approve` (and not the author) |
| Import Red Team reports | `redteam:import` |
| Reports, rule download, bundle and STIX export | `siem:export` |
| Add and edit IOCs / delete | `incidents:edit` / `incidents:delete` |

## Limitations

- The Wazuh and Suricata evaluators are subsets (no `if_matched_sid` frequency rules, no byte tests, no flowbits); the
  check lists what it did not evaluate, and the real tools must confirm the result.
- YARA: text, hex (with `??`; jumps and alternatives are reported as unsupported), regular expressions, `nocase`, `wide`,
  `ascii`, boolean conditions over strings; modules, loops, offsets and counts are reported as unsupported and not evaluated.
- Authenticode is reported as *present, not verified*: there is no trust store offline.
- One scenario ships in this release; Windows coverage is from benign Sysmon fixtures only.
- The assistant is rules-based and local; no language model writes rules or conclusions here.
