# Blue Team — defence coverage & analytical attack chains

`/<locale>/defense` (Blue Team → Detect). Two read-only views, both scoped to the organization and built only
from data Nazar already holds (monitoring, syslog-derived security events, the analyzer heartbeat, vulnerabilities,
device profiles). No device is ever contacted. Request (2): monitor every SOC / cybersecurity system and tie raw
events into analytical chains. Request (7): system status for DPI, firewalls and every kind of device.

## Security-control coverage (`GET /defense/coverage`)

A fixed catalogue of twelve control categories, each classified **healthy / partial / missing / unknown** from
real signals, with the evidence behind the verdict and a "act on this" flag:

| Control | Signal |
|---|---|
| Firewall | firewall-class devices + firewall log events reaching the SIEM |
| DPI / IDS / IPS | intrusion / deep-packet events (Suricata, Snort, "signature"…) |
| Endpoint protection | `edr` fact on hosts + endpoint/EDR/AV events |
| SIEM & log collection | analyzer heartbeat + active syslog sources + ingested events |
| Web application firewall | WAF / ModSecurity events |
| Web / DNS filtering | proxy / URL-filter events |
| E-mail security | spam / phishing / mail events |
| Vulnerability management | vulnerability records, open vs overdue |
| Identity / MFA | `mfa_admin` fact across assets |
| Backup & recovery | `backup` fact |
| Network segmentation | `segmented` fact |
| Device monitoring | up/down across every device class + active collectors |

A 0-100 coverage score (full marks when every control is healthy) and a live **rollup of every device class**
(up / down / unknown) plus the state of the **defensive devices** (firewalls, network sensors) themselves.

## Analytical attack chains (`GET /defense/chains`)

Recent attack events (`family = 'attack'`, with a source IP, bounded window) are grouped **by attacker** and each
event is mapped to a kill-chain phase by a word-boundary keyword classifier over its free-text category/name/action:
Reconnaissance → Initial access → Credential access → Execution/exploitation → Malware → Command & control →
Lateral movement → Collection → Exfiltration → Impact. Each chain shows the ordered steps with counts and an
example, the targets, severity and first/last seen; attackers are ranked by how far they reached. A **phase funnel**
sums every step across the window, so you see how far attacks got overall.

Code: `apps/api/sentinel_api/defense.py`, tests `apps/api/tests/test_defense.py` and the browser test in
`apps/web/scripts/secops-browser.mjs`. No migration — nothing is stored.
