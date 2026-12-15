# Dashboards: security widgets

The three mode dashboards on `/[locale]/status` (Easy, Professional, Expert) show only data Nazar holds. No widget
is a placeholder: when a figure has no data, the widget says what is missing and how to connect it.

## Data source: `GET /dashboard/security`

One read-only, member-scoped (tenant-isolated) summary, computed on request from:

| Part | Source |
| --- | --- |
| `posture` | vulnerability register, incidents, SIEM attack events, open device problems |
| `events` | `security_events` (syslog): rate over the last 5 minutes, 24 h total, per-hour buckets, enabled sources |
| `mttd` | incidents of the last 30 days: from the first evidence (monitoring alert opening, or the first attack event from the correlated address in the hour before) to the incident |
| `services`, `resources` | unresolved system problems of the last 7 days (a later "recovered" event for the same source, topic and subject closes them) |
| `risk_matrix` | active vulnerabilities per asset by severity, CISA KEV flag; `unassigned_vulns` counts the rest |

### Security posture score

`100 − Σ min(cap, count × points)`, never below 0. Grades: good ≥ 85, fair ≥ 60, poor below.

| Factor | Points | Cap |
| --- | --- | --- |
| Active vulnerabilities listed in CISA KEV | 15 | 30 |
| Critical vulnerabilities | 10 | 30 |
| High vulnerabilities | 4 | 16 |
| Vulnerabilities past their deadline | 3 | 12 |
| Open critical incidents | 12 | 24 |
| Open high incidents | 6 | 18 |
| Distinct high/critical attack sources (24 h) | 2 | 10 |
| Open device problems (links, VPN, HA, routing, licences, CPU, memory, disk, temperature, power, fans) | 3 | 12 |

Every factor is returned with its count and penalty, and the widget lists the ones that lower the score.

## Widgets by mode

- **Easy**: security posture, web applications (latest passive web check per registered web app), internet and links.
- **Professional**: device health from logs, security events (24 h), links/VPN/HA/routing/licences, AI diagnostics
  (analyzer, pending agent proposals, AI provider status).
- **Expert**: posture / events per second / MTTD KPIs, MITRE ATT&CK coverage (`/mitre`), asset risk matrix,
  security event stream (`/siem/events`), log ingestion throughput, AI agent findings (`/agent`).

Device health comes from what devices report in syslog. Numeric CPU/RAM/traffic series need SNMPv3 polling
(ROADMAP Release 1 item 3) or the Prometheus metrics profile (`METRICS.md`).
