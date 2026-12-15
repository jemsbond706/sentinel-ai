# SIEM, threat hunting and the Nazar AI agent

## Pipeline

```
devices ──syslog──▶ syslog receiver ──▶ syslog_messages
                                           │  (analyzer process, every 5 s, per organization cursor)
                                           ▼
                     attacks.attack()  /  system_events.classify()
                                           ▼
                                    security_events ──▶ SIEM pages, Security KPIs
                                           │
                                           ▼  (AI agent, same process, deterministic rules)
                              incidents (origin = agent)  +  agent_proposals (block_ip)
                                           │
                                           ▼
                              Telegram (high/critical incidents), web approval
```

- **Analyzer** (compose service `analyzer`, on by default): reads the syslog lines each organization received
  after its cursor, starting with the last 7 days of backlog. It parses each line once and stores attack and
  device-health events in `security_events`, which are kept for 90 days. The service runs read-only with no
  capabilities and talks only to PostgreSQL.
- **SIEM** (`/siem`, API `/siem/summary`, `/siem/events`):
  - KPIs, an hourly timeline, top attacking addresses (with a pivot to hunting), and top attacks.
  - Device problems that have not recovered yet.
  - A filterable event list with paging.
- **Threat hunting** (`/hunting`, API `/siem/search`): a literal text or IP search over the raw syslog lines kept
  for the organization, 1 h to 30 days, at most 200 rows. Matches are highlighted.

## AI agent (`/agents`, API `/agent`)

| Tier | What the agent does | Who decides |
|---|---|---|
| 1 — automatic | Opens an incident when 3+ high/critical attack events, or 100+ repeats, come from one address within 15 min. Opens an incident when a high/critical device problem has not recovered within 10 min. Adds MITRE techniques (T1498, T1595, T1110, T1190) and the evidence. Notes on the incident when the device recovers. Telegram announces the new incident. | the agent |
| 2 — prepared, approved by a person | Proposes blocking a **public** attacker address and shows the exact commands for FortiGate, Palo Alto, Cisco ASA, MikroTik and nftables, with the reporting vendor first. An administrator approves or rejects it, runs the commands, then presses "applied". A proposal expires after 24 h. | an organization administrator |
| 3 — never | Logging in to devices, storing device credentials, exploits, password attacks, closing incidents, changing its own rules or permissions. Internal addresses never get a block proposal (they are investigated instead). | — |

- Every decision is written to the incident timeline and the activity log, with who made it and when.
- The approval routes are only reachable with an administrator's session; the agent has no route to
  approve its own proposals.
- One open incident per correlation key (`attack:<ip>`, `system:<source>:<kind>:<subject>`), enforced by a
  partial unique index. After the incident is resolved or closed, a new incident can be opened.

## Verified on the QA stack (2026-12-06)

- The analyzer extracted 19 events from earlier lab syslog lines covering 7 vendors. It then opened 2 incidents for
  device problems that had stayed open for more than 10 minutes (VPN tunnel down, PSU failed).
- Three `tcp_syn_flood` lines from 45.155.205.233 → incident INC-0017 (critical, T1498) and a block proposal.
  The proposal was approved through the API and the FortiGate commands appeared. It was marked applied, and a
  second "applied" was refused with 409.
- An IPsec "tunnel-up" line → the agent added a recovery note to the VPN incident and left it open for a
  person to resolve.
- In the browser: a MikroTik BRUTEFORCE line and Cisco IDS lines from 5.188.10.1 → a proposal on `/agents`.
  "Tasdiqlash" showed `shun 5.188.10.1` first (the reporting vendor), and "Firewall'da qo'lladim" marked it
  applied. The SIEM and hunting pages showed the address and highlighted the matches. None of the pages
  overflow at 360 px.
