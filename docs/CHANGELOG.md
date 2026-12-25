# Changelog

## Unreleased

- Dashboard Studio shows a read-only view unless the organization role is confirmed as admin.
  A failed list request now has its own error message.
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
