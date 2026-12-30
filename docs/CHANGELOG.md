# Changelog

## Unreleased

- Stage report with a status for every requirement: [NAZAR_STAGE3_QA_REPORT](NAZAR_STAGE3_QA_REPORT.md).
- Packages and offline licence (`editions.py`, `GET /license`): Community, Starter, Business and Enterprise are
  described in a configurable file with no prices; a licence is an Ed25519-signed manifest checked against public keys
  from the installation's own configuration, with no network call. Nothing is enforced yet and nothing is billed
  ([NAZAR_EDITIONS_AND_LICENSING](NAZAR_EDITIONS_AND_LICENSING.md)).
- Command Center rounds now run in a decided order (watching agents, then assessing ones, then control assessment,
  command agents last; within a rank the agent that waited longest), so a round that runs out of time leaves the
  least urgent behind. A task that timed out or lost its connection is tried once more (two attempts at most, event
  `retrying`); a mistake in an agent's own code is not retried, and a stopped organization gets no second attempt.
- Command Center connectors now take exactly seven states: `NOT_CONFIGURED`, `CONNECTED`, `DEGRADED`, `STALE`, `ERROR`,
  `UNSUPPORTED`, `DISABLED` (`OFFLINE` and the never-produced `AUTH_FAILED` are gone). A source whose data stopped is
  `STALE`, one whose every instance fails is `ERROR`, one switched off is `DISABLED` instead of looking never set up.
- Command Center: 28 more agents have handlers (66 of 92 built, 26 planned, none verified on a real source):
  B04, B05, B07, B16–B19, B21, B24, B26–B28, S02, S08–S10, S14, R03, R04, R10, R12, A01, A02, A06, A09, G07, G09, G10.
  All read-only over records Nazar already stores; each of the 26 left planned has its missing data source named in
  [NAZAR_AGENT_COVERAGE](NAZAR_AGENT_COVERAGE.md). Evidence references to a device now open its passport.
- Attached SOCs and continuous control assessment inside the Command Center (`/command-center/grc`, migration 052):
  the catalogue grows from 80 to **92 agents** with twelve GRC agents C01–C12, all with handlers (38 built, 54 planned,
  none verified on a real source). Registry of SOCs, sites and zones; versioned control profiles approved by a second
  person and sealed; 15 built-in read-only checks; verdicts PASS, FAIL, PARTIAL, UNKNOWN, STALE, NOT_ASSESSED,
  NOT_APPLICABLE, ERROR, MANUAL_REVIEW_REQUIRED; coverage and pass rates with N/A on a zero denominator; corrective
  actions closed only by a fresh PASS; exceptions that never turn FAIL into PASS; signed verdict-only summaries for
  remote units; the head's conclusion; an OSCAL-like export; hourly job `grc_round`; seven new pages.
  **Not a certificate or legal opinion; the shipped baseline is a DEMO draft; no real SOC was attached.**
  Sealing and exchange keys need `NAZAR_SECRET_KEY`. No new service or dependency.
  See [NAZAR_FEDERATED_SOC_ARCHITECTURE](NAZAR_FEDERATED_SOC_ARCHITECTURE.md), [NAZAR_CONTINUOUS_COMPLIANCE](NAZAR_CONTINUOUS_COMPLIANCE.md),
  [NAZAR_CONTROL_COVERAGE_MATRIX](NAZAR_CONTROL_COVERAGE_MATRIX.md) and [NAZAR_GRC_QA_REPORT](NAZAR_GRC_QA_REPORT.md).

- AI Agent Command Center, the fifth direction (`/command`): a catalogue of 80 agents with permanent IDs, of which
  **26 have handlers** (read-only, over data Nazar already holds) and **54 are planned** and refuse to run; none is
  verified on a real source. Task log, scheduled round every 15 minutes (`agent_round`), a rule-composed Director
  briefing in eight parts, truthful agent and connector statuses, proposals with two-person approval, an emergency
  stop and a hash-chained audit log. **Nothing is executed on any device and no language model is called.**
  New module `agents` and workspace `command`; migration 051; no new service, variable or dependency.
  See [NAZAR_AGENT_ARCHITECTURE](NAZAR_AGENT_ARCHITECTURE.md), [NAZAR_IMPLEMENTATION_PROGRESS](NAZAR_IMPLEMENTATION_PROGRESS.md),
  [NAZAR_SECURITY_MODEL](NAZAR_SECURITY_MODEL.md), [NAZAR_RUNBOOK](NAZAR_RUNBOOK.md) and [NAZAR_QA_REPORT](NAZAR_QA_REPORT.md).

- Release Candidate 1: open work joined ([EXPERT_REVIEW](EXPERT_REVIEW.md)) and the expert review closed ([SECURITY_FINDINGS](SECURITY_FINDINGS.md)).
  **On upgrade:** an administrator without a second factor now also needs an enrollment code
  (`accounts enrollment-code <name>` in the `migrate` service, or from another administrator).
- The API keeps database connections open (`POSTGRES_POOL`, 20): 2.5 times the requests at 10,000 devices.
- Web checks reach only the pinned address of the approved target and stop when the authorization ends.
- `GET /activity/integrity` says whether the activity log is still what was written.

- Dashboard builder clears the previous proposal on edits and retries. The request text stays fixed while generating or saving so the visible panels always belong to it.
- File Intelligence, second step: script language and imports (Python, JavaScript, PowerShell, shell), obfuscation and
  encryption-capability indicators, nested archive listing with depth, entry, size, ratio and time limits (RAR and 7z are
  reported as not read, never guessed), matches against the organization's IOC catalogue, and an optional local ClamAV
  adapter (`NAZAR_CLAMAV_ADDRESS`; off by default, reported as *not configured* or *unavailable*, never as clean).
  New `POST /malware/{id}/review`: the local model reads only masked indicator lines with their evidence IDs and answers in
  fixed codes; answers with invented IDs, unknown codes or a network claim without network evidence are refused and the
  rules' view is shown instead, named as such. A data transfer is never stated as confirmed from a file alone.
  YARA rules in the Detection Engineering Center are now regression-tested against a synthetic, inert sample corpus
  (`purple/yara-corpus`). An IOC can only be linked to an incident of the same organization; NUL bytes in text fields give 422.
- [Purple Team Labs](PURPLE_TEAM_LABS.md): offline replay of the synthetic scenario *Suspicious Web Server Activity* (recon, execution, persistence)
  through Suricata, Wazuh, Sigma and correlation rules, with scorecard, ATT&CK coverage, retest, "no alert" checklist and reports.
  New Detection Engineering Center (versions, diff, rollback, regression, second-person approval, hash-chained audit), IOC catalogue
  with STIX 2.1, import of Nmap/Caldera/Metasploit reports for the Red→Blue hand-off, and File Intelligence in malware reports
  (true type, e-mail, ELF, signature presence, data-transfer capabilities, evidence IDs, organization YARA rules).
  Migration 048 only adds tables. Nothing is installed on sensors and no external service is called.

- [Lab](LAB.md) now replays four synthetic scenarios in the Red Team workspace. Users can pause, step through events and download the visible test logs without writing to monitoring or SIEM.

- Signed-in users see only workspaces confirmed by their profile. If the profile cannot be loaded,
  the launcher reports an error instead of offering every workspace. The legacy map requires all four.
  The web CI job runs the synthetic workspace and monitoring checks immediately after building Next.

- Security intelligence: asset passports with explainable risk, blind spots and data quality, security scores, digital twin with
  failure simulation, knowledge graph, investigations, incident replay, tested detection rules (Sigma), Purple Intelligence, evidence
  center, lessons learned, shift handover, security calendar, official reports in six formats, controlled self-healing, proactive advice.
- Integration engine with 19 declarative plugins, webhook, file and scheduled read. A new `intelligence` container runs the schedule.
- Two-step sign-in with an authenticator app. `accounts reset-mfa` turns it off for a lost phone.
- Four independent workspaces, new dashboard engine and builder, role matrix. Search answers are bound to their question and session.
- New settings: `NAZAR_SECRET_KEY`, `DATASOURCE_ALLOWED_CIDRS`. Migrations 037–041 only add tables and columns.

- Monitoring now shows device status totals in a ring beside the overall assessment. On small screens
  you can jump straight to the feed. New signals have a text badge, and opening the new signal count
  focuses the first matching row. Long titles stay readable in the details panel.
- The monitor pauses refreshes through a write and its server response. An old administrator role
  cannot keep alert actions visible during an outage. The details panel retains confirmed changes
  when an alert leaves the list and avoids ambiguous name matches in incomplete device inventories.
  Existing deployment settings, API endpoints and stored data are unchanged.

- Status, topology and incident pages now open alerts through links bound to the originating session.
  Existing direct links remain supported. Unknown alert identifiers are removed from the browser location.

- Check the account before loading a refresh or following a monitoring link with device details.
  The notification menu can open retained history during a list outage in the same session.

- Monitoring labels real and simulated alerts per device. A newly retrieved alert history updates
  confirmed closures. The page marks old check results as stale and updates the notification menu
  directly when alert access changes. Device status text uses the theme's high-contrast text color.

- Administrators can confirm removal of retired simulator targets before saving a collector policy.
  Alert history distinguishes device retirement from recovery. Out-of-window activity cannot produce
  a quiet chart, and a malformed session response no longer hides a source's refusal.

- Monitoring now opens with a status summary, six indicators and a searchable feed of alerts and security
  events. Select a signal to inspect its source, affected device and audit history. The activity chart
  and its table use UTC dates and hours. A full-screen details view is available on phones.
- Choose manual refresh or an interval of 30 seconds, one minute or five minutes. A hidden tab suspends
  polling. The page distinguishes an outage from an empty result, an expired session and a denied source.
  The last complete refresh time remains visible during a partial outage.
- Monitoring refresh updates the notification menu and untouched settings. Conflicting drafts are blocked
  until reloaded. Duplicate alerts count once and inconsistent device or event totals cannot produce an
  all-clear. Switching accounts clears the command palette. Search checks for a session change even when
  automatic refresh is off. Temporary outages preserve drafts and disable saving until recovery.
  Opening new signals clears filters. An open audit history retries on the next refresh after an outage.
  The chart preserves the returned time window at UTC hour boundaries. Contradictory totals hide the
  chart and retain risk warnings. The new-signal count tracks rows still available in the feed.
  Device search and signal ordering use device names and precise event timestamps.
- Changing accounts clears previous monitoring data, notifications, filters and forms. The server rejects
  submissions from a previous session. Incomplete collector settings stay read-only. Historical alerts
  remain accessible after the device is deleted. Existing API roles, database and deployment settings
  are unchanged. See [Monitoring](MONITORING_OVERVIEW.md) for tests and limitations.

- AI Studio can resume planning and implementation locally in WSL using private checkpoints. Queue errors now distinguish an elapsed job limit from an early cancellation and report observed reconnect attempts.

- AI Studio requests GPT-6.3 Astra for planning and code review, and Claude Fable 5.2 for specification review, implementation and repairs.

- [AI Studio](AI_STUDIO.md) now sends an owner-approved Codex prompt to Claude Code for implementation and one possible repair. Codex audits the staged changes against the original request and specification before a draft PR can open.

- Less reading, more doing: static rule and how-to banners (Red Team, Scope, Pentest, Web checks, Collectors,
  Playbooks) fold into a one-line "Rules and notes" toggle (`info-note.tsx`). Dashboard widgets drop the
  "Source · Updated" footer under every panel and the "Live" badge (live is the normal case); the source and time
  are in the title tooltip, and Synthetic/Demo/Planned badges and the synthetic-environment banner stay visible.
  The Red Team radar uses the calm navy frame of the other live maps; severity colours are unchanged.
- Fix: a global `.sev-*` background rule turned incident number chips into unreadable red-on-red blocks (AI
  diagnostics widget) and filled threat-map counters, SIEM rows and topology problem items; it now applies only
  to severity bars, legend swatches and solid severity chips.

- Easier on the eyes: Red Team and Blue Team zones keep the chosen theme instead of restyling the whole shell —
  no monospace body text, scanlines, glow, glitch, blinking cursor, terminal/SOC breadcrumb prefixes, grid
  background, HUD corners, radar sweep or full-screen entry sequence. A zone shows one thin cue (top-bar line,
  sidebar marker, title bar); the Red Team cue is a muted rose so red keeps meaning "critical". Panel headings use
  the text colour; form submit buttons are tinted instead of solid; link underlines are softer and feed entries
  no longer render as walls of underlined links. Monitoring now opens with "Checking your real network": the page
  watches synthetic devices, and the three steps (inventory → scope → collector) to check real devices.

- Dashboard studio (`/dashboards`, System zone): a Kibana-style builder that lets a person arrange their own
  dashboard from a fixed widget catalog and save it. Ten widgets (events timeline, security posture gauge,
  open incidents, attack sources, active log sources, attacks-by-severity, vulnerabilities-by-severity,
  automation rules, active playbooks, top risky assets) each draw live figures Nazar already holds; every
  widget offers a visualisation choice (bars/line/gauge/stat/donut/table where applicable) and three sizes,
  and can be reordered or removed. Layouts are per-organization, validated against the catalog server-side
  (unknown widget, disallowed viz, bad size and duplicate ids are rejected), and persisted layout-only —
  figures are always fetched fresh. Charts animate on render (bars grow, marks draw in, cards rise), with a
  reduced-motion fallback. API: `/custom-dashboards` (catalog, metrics bundle, CRUD; create/update/delete are
  Admin). Migration 035. See docs/CUSTOM_DASHBOARDS.md.

- SOC console (`/soc`, Blue Team): a live security-operations workspace that brings SIEM and SOAR onto one
  screen, instead of scattered cards. A threat-level banner and KPI strip sit above three columns: a live
  event stream (the SIEM tail, severity-coloured), correlation (top attack sources, top attack types, an
  over-time bar), and automated response (active SOAR rules with their trigger→actions and fire counts,
  recent responses, and the waiting queues). It auto-refreshes every 10s with a pause toggle and a time
  window (1h/6h/24h/3d); refresh re-runs the server fetch, so figures stay live. Reuses existing APIs
  (`/siem/summary`, `/siem/events`, `/automation`, `/dashboard/security`) — no new endpoint. See
  docs/SOC_CONSOLE.md.

- Feature toggles — a dedicated control panel (`/features`, Settings) where an administrator turns optional
  modules on or off in one place. A disabled module is hidden from the sidebar navigation; core modules
  (status, alerts, incidents, SIEM, device inventory) are never listed and cannot be switched off. State is
  per-organization and opt-out (everything starts on; only switched-off modules are stored). New API
  `GET /features` (member) and `PUT /features/{key}` (admin), table `org_features` (migration 036); the web
  shell reads the disabled set and filters the nav. See docs/FEATURE_TOGGLES.md.

- AI situation brief on the home dashboard: the whole security posture in a few plain sentences
  with the single next step, so a non-expert understands the state at a glance. A deterministic
  brief (posture, headline, 2-4 highlights, next action) is built instantly from real figures in
  Uzbek/English/Russian and is always shown; "Rewrite with AI" asks the connected local model to
  restate those same facts in natural language (facts-only, sanitised, posture stays data-derived,
  cached per language). Quality tracks the selected chat model — gemma3:4b reads more naturally
  than qwen3:4b for Uzbek. Migration 034. See docs/DASHBOARD_BRIEF.md.

- Attack-map appearance is fully selectable (Blue Team): the geo map gains a **projection** picker
  (flat Natural Earth, spinning globe, Mercator, equirectangular) and a **theme** picker (Midnight, Slate,
  Mono, Ocean, Neon) that recolours the ocean, land, borders and graticule. Previously only a flat/globe
  toggle in one fixed colour scheme existed. Attack arcs, severity colours and the offline-GeoIP privacy
  guarantee are unchanged; the globe still auto-rotates (stilled under `prefers-reduced-motion`).

- Unified network topology visuals + traffic flow (Blue/System): every topology view now shares one
  draw.io-style visual language from `topology-visual.ts` — the same device glyphs (firewall, router,
  switch, server, VM), the same health colours, and the same animated traffic-flow links. The dashboard
  mini-map (expert status) previously drew plain circles with static dashes; it now matches the full
  topology workspace, with moving traffic on its links too. The full map's flow lines also got a subtle
  glow. Motion is suppressed under `prefers-reduced-motion`.

- AI red-team planner (`/redteam-ai`, Red Team): an AI-assisted, scope-gated pentest *plan* — ordered phases
  mapped to OSI layers and MITRE ATT&CK, concrete steps for a human to run, the evidence to capture, and benign
  test artifacts (the EICAR anti-malware test string, a marker file) — for hosts, networks, web apps, phones,
  IoT, AI systems and firewalls. Safety boundary: Nazar never runs a step and never generates working exploit or
  malware code; the structured plan is a curated, deterministic playbook, and a local model (no billable call)
  only adds a sanitised prose priority note. Plans out of approved scope are flagged "do not execute". Stored
  (migration 033) so the work can be printed as evidence. See docs/REDTEAM_AI.md.

- Blue Team — defence coverage & analytical attack chains (`/defense`): one page that answers "is every SOC
  system watching us, and how do recent attacks chain together?". Twelve security controls (firewall, DPI/IDS,
  endpoint, SIEM, WAF, web/DNS filtering, e-mail, vulnerability management, MFA, backup, segmentation, device
  monitoring) each scored healthy/partial/missing/unknown from real signals with evidence; a live up/down rollup
  of every device class and the defensive sensors; and recent attack events grouped by attacker into ordered
  kill-chain sequences with a phase funnel. Read-only, built from existing data — no new storage, no device
  contacted. See docs/DEFENSE.md.

- Compacter dashboards: the live attack map, system map and red radar are capped to a sensible height, and the
  margins around maps and the glance grid are tighter, so zone pages no longer run far down the screen. The maps
  stay fully interactive (coordinates are computed from the real size).

- Firewall & control audit (`/control-audit`, Red Team): paste or upload a firewall policy, router ACL, host
  firewall, cloud security group, WAF or proxy rule set; Nazar parses it (iptables, Cisco ACL, FortiGate, UFW, CSV)
  and reports misconfigurations — any-any rules, insecure services exposed to the internet, missing default-deny,
  management from anywhere, dead/shadowed rules — each with the exact rule, its OSI layer, how to fix it and a
  printable evidence report. Reading a config needs no scope authorization. Migration 032. See docs/CONTROL_AUDIT.md.
- Fix: continuous assessment failed (500) when the organization had an AI-firewall policy set — `gather()`
  read the policy row by integer index on a dict cursor (`policy[0]`), raising `KeyError: 0`, so adding a phone
  or running the assessment errored for any org with a policy. Read it by name (`policy["mode"]`).

- Continuous assessment (`/assessment`, Red Team): devices, IoT/cameras, phones and AI assets are re-assessed every
  10 minutes and on every change. New systems are covered automatically and fixed problems close after a re-check.
  Each finding comes with how to fix it, and each system has a printable expert report with a device profile and
  checklist. Nazar never logs in to devices; active testing stays scope-gated. Migration 031. See
  docs/CONTINUOUS_ASSESSMENT.md.
- Activity log: new `security` and `automation` categories, so file analysis, SOAR and assessment entries are no
  longer filed under `system`.
- Event timelines stack time, tag and text in narrow panels (container query).

- File analysis (`/malware`): static malware analysis without running or storing the file. Covers PE imports and
  sections, Office macros (decompressed), PDF actions, scripts and shortcuts (encoded PowerShell decoded), archives
  and IOCs. Gives a weighted verdict with MITRE techniques and plain-language reasons and steps, offers an optional
  VirusTotal hash lookup, and opens an incident in one click. Migration 030. See docs/MALWARE_ANALYSIS.md.

- Dashboards at a glance: zone hubs lead with verdict, KPIs, a 24-hour hourly chart (hover and table view) and a
  "what happened lately" timeline; Red Team adds attack-surface coverage and riskiest targets. Section tiles and
  detailed widgets are folded; System status is about half as long. `/siem/summary` timeline adds `severe`.

- SOAR automation centre (`/automation`): response rules (attack, device down, new incident, AI threat → incident,
  reputation check, playbook, notification, firewall block proposal for approval), five one-click templates, a run log
  with every step, a queue of everything waiting for a person and the state of every connected system and device.
  Migration 029. See docs/SOAR.md.

- Zone environments: Red Team becomes an operator's terminal (red/green, monospace, scanlines) and Blue Team a
  security operations centre (HUD, radar sweep, THREATCON gauge). Each hub has a read-only console with one-click
  actions, small forms and typed commands (scope check, recon, targets, findings; hunt, intel, attackers,
  incidents; ATT&CK and CVE lookups); every answer ends with a plain next step. See docs/ZONE_CONSOLES.md.

- Collector SNMP: a device whose sysObjectID is not an OID no longer blocks a collector's results; the agent
  drops a batch Nazar refuses for its content; a new address clears old SNMP values; `AES-256` uses the standard
  key derivation and `AES-256-C` the Cisco one; only result uploads accept 256 KiB bodies.
- Live maps: counts and the coverage score cover every asset (maps still draw 120); coverage finds logs from
  every device behind a shared syslog source; migration 028 adds indexes for the polled queries.
- Attack map: totals count the whole window, countries are not duplicated, aggregates are made at most every 10 s while attacks arrive,
  pause/resume no longer replays events and a new period starts a fresh map; the radar layout is computed once
  per data change instead of every frame.

- Document the GitHub contribution workflow, product roadmap, implementation status, security requirements, deployment and AI integration.
- Add a local Compose update script that fast-forwards to an explicitly selected GitHub main commit and checks service readiness.
- Extend runtime artifact ignore rules and add CI secret scanning.
- Refresh the web lockfile to address security advisories in the development dependencies cross-spawn and minimatch.

## Existing milestones

- Sprint 4 added a tenant opt-in, socket-free collector with ICMP and SNMPv3 mock fixtures, auditing and dashboard status.
- Sprint 3 added scheduled synthetic monitoring, alert acknowledgment and recovery history.
- Sprint 2 added tenant-scoped inventory, topology, synthetic discovery and history.
- Sprint 1 established the Compose stack, local accounts, bilingual dashboard and CI.
