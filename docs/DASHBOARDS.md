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

## At a glance (zone hubs)

Every zone hub leads with the same reading order, so one look answers "is it bad, since when, what now":

1. **Verdict and next steps** (zone hero).
2. **KPI strip**, shown in every mode.
3. **Picture over time**: hourly stacked columns for the last 24 hours (Blue: critical/high attacks, other attacks,
   device problems; System: device problems). Hover or focus a column for exact figures; "Show as a table" gives the
   same numbers as a table. Colours are the reserved status colours, checked for colour-blind separation
   (red / yellow / blue; the light theme uses a lighter yellow for the chart).
4. **What happened lately**: a vertical timeline (newest first) of incidents, attacker addresses, device problems,
   unanswered devices and new findings, each linking to its page.
5. Red Team adds **attack surface coverage** (tested in 90 days / in scope but untested / out of scope) and the
   **riskiest targets** (open findings weighted by severity).
6. The maps and consoles follow; the section tiles sit under "All sections" and the detailed System status widgets
   under "Detailed figures". Both start open (they are a zone's navigation and the reason to pick Professional or
   Expert) and can be folded away by the reader.

Code: `app/glance.tsx`, `app/viz/Timeline.tsx`, `app/viz/EventTimeline.tsx`, `app/viz/buckets.ts`; test
`scripts/glance.test.mjs`.
