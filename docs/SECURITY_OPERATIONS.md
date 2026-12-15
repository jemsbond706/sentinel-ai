# Security operations: incidents, playbooks, vulnerabilities, MITRE ATT&CK

Status: implemented and tested (`test_incidents.py`, `secops-smoke.mjs`, `secops-browser.mjs`). Nothing in
these modules acts on infrastructure: they record, track and report decisions people make.

## Incidents (`/incidents`, API `/incidents`)

- Fields: title, description, severity (low–critical), status, asset, linked monitoring alert, assignee
  (must be a member of the same organization), up to 20 MITRE ATT&CK technique IDs (validated).
- Lifecycle: `open → investigating → contained → resolved → closed`; `contained → investigating`;
  `resolved/closed → investigating` (reopen). Other jumps return `409 invalid_transition`. Resolving and
  reopening need a note (`422 note_required`). Reopening clears `resolved_at` and `closed_at`.
- One incident per monitoring alert (unique index). Monitoring shows "Open incident" next to each alert.
- Every change is a row in `incident_events` (timeline) and an event in the activity log (`incidents`).
- KPIs: active, critical, high, untriaged, resolved in 30 days, mean time to resolve (30 days).
- Writes need the admin role; viewers read. Another organization's incident answers 404.

## Response playbooks (`/playbooks`)

Six built-in checklists (phishing, ransomware, malware, compromised account, denial of service, data
leak) grouped by NIST SP 800-61 phases, in English and Uzbek. A playbook is attached to an incident and
its steps are ticked by a person; every tick is audited. Nazar never executes a step.

## Vulnerabilities (`/vulnerabilities`, API `/vulnerabilities`)

- A CVSS score decides the severity (0.1–3.9 low, 4.0–6.9 medium, 7.0–8.9 high, 9.0–10 critical);
  without one, the chosen severity is used. CVE (`CVE-YYYY-NNNN+`), CWE and CVSS vector are validated.
- Deduplication: fingerprint = SHA-256 of (sorted CVEs or normalized title, CWE, asset). A repeat report
  increments `occurrences` and `last_seen` instead of adding a row.
- SLA due date from first report: critical 7 days, high 30, medium 90, low 180. Overdue is computed.
- Status: open, in progress, accepted (needs a note and an end date within 365 days), fixed and false
  positive (need a note), reopen to open (new due date).
- Source is `manual` only. Assessment adapters (see `ARCHITECTURE_V4.md` §1) will write the same schema.

## MITRE ATT&CK (`/mitre`, API `/mitre`)

14 Enterprise tactics and a curated set of 75 common techniques (not the full catalogue). Cells show
how many incidents carry each technique (and whether one is active) and which playbooks cover it.
ATT&CK® is a registered trademark of The MITRE Corporation; IDs and names are used under its terms.

## Roadmap pages

The 9 modules that are not built yet (SIEM, threat hunting, configuration history, custom
dashboards, Pentest Center, AI Security Shield, Continuous Learning, Security Lab, AI agents) open a
page that says "Not working yet" and lists what the module will do, what it needs first, its safety
rules, and links to modules that already work. These pages do not collect, scan or analyse anything.

Syslog was the first roadmap page to become a working module: see `SYSLOG.md`.
