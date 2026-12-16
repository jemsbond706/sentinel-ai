# Live zone maps and infrastructure coverage

Each zone has its own map with its own data and temperament. None of them invents traffic: when nothing flows,
the map says so.

| Zone | Map | Data | What it shows |
|---|---|---|---|
| System status (`/status`) | Channel map | `GET /live/system` | Every channel Nazar depends on: collector agents → Nazar, device checks, syslog sources → Nazar, Internet → edge firewalls. Moving dots are real flow, at the measured rate (samples, log messages and edge events in the last 5 minutes). A channel with no flow is a red dashed line; a device never checked hangs off Nazar on a grey dotted line. Logical layout, not geography. |
| Blue Team (`/blue`, `/threat-map`) | Attack map | `GET /siem/geo` | Attacks from the organization's firewall logs flying to its place, by severity; top source countries, latest attacks and the most attacked internal devices. Offline GeoIP (see THREAT_MAP.md). |
| Red Team (`/red`) | Radar | `GET /live/red` | Authorized attack surface. Sectors are asset kinds, rings are days since the last pentest engagement (≤ 7, ≤ 30, ≤ 90, older or never); outside the scope edge lies what no approved, valid scope covers (exclusions honoured). Colour is the worst confirmed finding or open vulnerability; brackets mark a test in progress. Read-only: nothing on the radar starts a test. |

All three refresh themselves (10 s, 5 s, 15 s), pause while the tab is hidden, keep the last picture when a
request fails, work in full screen, respect "reduce motion" and stay inside a 375 px screen.

Maps draw at most 120 devices (the response says `truncated`); every count, the radar totals and the coverage
score use all of the organization's assets. Polling stays cheap on large data: collector throughput and a
device's own logs use the indexes of migration 028, the vendor is looked up only for drawn devices and only in
their latest messages, and the attack map's window aggregates are made at most every 10 seconds per organization
while attacks arrive (reused up to 60 s when none do).

## Device pictures and vendors

Every device is drawn as a picture of what it is (rack server, router with antennas, switch with ports,
firewall wall, virtual machine, storage, collector antenna, log file), with its state as frame colour and dot.
Under the name stands the vendor in a colour close to its brand: from SNMP (`sysObjectID`, `sysDescr`) when the
agent reads it, otherwise from the vendor the analyzer recognised in the device's own logs in the last day. No
vendor logo is copied; vendors are named in text. The same pictures appear in the legends, the radar, the most
attacked devices and the coverage gaps.

## Coverage (home page)

`GET /live/coverage`, refreshed every 30 seconds, answers "is every device watched, analysed and tested?":

- **Monitoring** (System status): a check in the last 15 minutes, from a collector agent or the server monitor.
- **Log analysis** (Blue Team): the device's own address sent syslog in 24 h, or a live syslog source is tied to
  it. A source is a network many devices log through, so its last sender alone does not decide.
- **Authorized testing** (Red Team): inside an approved, valid scope and part of a pentest engagement in 90 days.
- **AI**: protection of AI (AI Firewall mode, AI services and how many are not approved, open AI threats) and
  AI-assisted defence (Nazar AI assistant configured, agent proposals waiting).

The score is the share of the three device layers that are in place; gaps are listed with the step that closes
them (add to a collector, send its syslog, plan a test or add it to a scope).

"Continuous" means: collectors check on their interval, the syslog receiver and analyzer work as logs arrive,
and these pages re-read the result. Authorized testing stays a human decision in the Pentest Center.

## Verified (2026-12-16)

- Local stack (Postgres 16, API, Next.js, Chrome) with 12 devices, 2 collectors (one silent), 4 syslog sources
  (one silent), a scope with an exclusion, two engagements and findings: every map drew the expected state; no
  console or hydration errors in uz and ru; no horizontal overflow at 1440 and 375 px.
- Unit tests: scope with exclusions, device states, coverage layers, score and gaps.
- `collectors-smoke.mjs` (Compose): the channel map shows a real enrolled agent alive and its devices answering;
  radar and coverage see the devices; another organization sees none of them.
- `secops-browser.mjs`: each zone map is at least 300 px tall and 60 % of the screen wide, on desktop and phone.
