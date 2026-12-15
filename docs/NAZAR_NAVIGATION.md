# Nazar — home page and the six directions

Status of this document: **first job of the Nazar product brief** (home page + navigation). Every inner page lists
what already works, where its data comes from, what API it still needs and how it will be accepted. Labels in the
UI follow the same three words: **Jonli / Live** (real data from this installation), **Demo** (simulated collector or
sample data), **Rejada / Planned** (not built yet).

## Home page (`/{locale}`)

After sign-in the home page is the same in every experience mode:

| Column | Card | Page | Card subtitle (uz) |
|---|---|---|---|
| Monitoring | Ogohlantirishlar | `/alerts` | Barcha tizimlardan kelgan signallar |
| Monitoring | Tizimlar holati | `/status` | Tarmoq, serverlar va xizmatlar |
| Monitoring | Kiberxavfsizlik | `/security` | Hujum signallari, SIEM va hodisalar |
| Amaliy ishlar | Tizimlarni boshqarish | `/operations` | Serverlarni sozlash va xizmat ishlari |
| Amaliy ishlar | Blue Team | `/blue` | Hodisalarni tekshirish va javob choralari |
| Amaliy ishlar | Red Team | `/red` | Ruxsatli pentest va qayta tekshiruv |

- Two columns side by side from 48rem; one column (Monitoring first) on phones. No horizontal scroll at 320 px.
- Cards show a live count badge only when the API answered (open alerts, active incidents, authorizations in force);
  a failed or forbidden request shows no badge rather than a zero.
- The top bar keeps the Nazar mark, search, notifications and the **Profil** menu (language uz/ru/en, experience
  mode, theme, change password, sign out). Uzbek is the default language.
- Signed-out visitors still see the clearly labelled demo dashboard and the sign-in link.
- Every inner page has a breadcrumb `Bosh sahifa › column › direction › module`, so the user always sees where they
  are and returns home in one click. Existing module pages (`/assets`, `/topology`, `/monitoring`, `/incidents`, …)
  carry the breadcrumb of the direction they belong to (`apps/web/app/home-copy.ts`, `moduleSection`).
- The side navigation starts with the two columns (Monitoring, Amaliy ishlar) in every mode; the modules follow.

## 2.1 Ogohlantirishlar — `/alerts`

- **Now:** one list of every open monitoring alert, unreviewed first, then oldest first. Columns: level, opened,
  branch, asset (links to the asset card), source, status, owner. The source is labelled Demo because the collector is
  simulated. Branch and owner show `—` with a note, because they are not recorded yet.
- **Data:** `GET /monitoring/alerts` (org-scoped). Syslog and the activity log are linked as modules.
- **API needed:** a unified `alerts` table (source, severity, branch, asset, fingerprint, first_seen, last_seen,
  count, status, assignee, links) fed by monitoring, syslog rules and future SIEM connectors;
  `POST /alerts/{id}/acknowledge|assign|link`.
- **Acceptance:** critical and unreviewed on top; filters for severity/branch/system/source/date/status;
  duplicates merged with first/last time and count; a technical alert links to a Systems management task and a
  security alert to a Blue Team investigation, both with a link back.

## 2.2 Tizimlar holati — `/status`

- **Now:** the existing mode dashboards (Easy summary, Professional metrics, Expert command centre) moved here
  unchanged, then links to Asset inventory, Network topology, Monitoring checks and Systems.
- **Data:** `/assets`, `/monitoring`, `/collectors` (real collector agents), `/topology`, `/collector`, `/systems`.
- **API needed:** asset fields branch, owner, state (healthy, warning, down, monitoring lost, maintenance),
  service dependencies; metric ingestion (CPU, RAM, disk, response time, packet loss, last backup) from a real source.
- **Acceptance:** overview, inventory, topology and dependency views; asset card with branch, owner, last data time,
  metrics, dependent services, open alerts and history; missing or stale data said in words; samples marked Demo.

## 2.3 Kiberxavfsizlik — `/security`

- **Now:** live KPIs for active and critical incidents, open and overdue vulnerabilities, and syslog errors in the
  last four hours. A permanent notice says no SIEM, endpoint, firewall or identity source is connected, so there is
  not enough data to judge attacks.
- **Data:** `/incidents`, `/vulnerabilities`, `/syslog/messages`.
- **API needed:** connectors for SIEM, EDR, firewall and identity; signal classification (likely attack, confirmed
  incident, false positive, missing telemetry); `POST /incidents` from a signal with de-duplication.
- **Acceptance:** each signal shows source, time, asset, risk, evidence and the linked incident; "Ma’lumot yetarli
  emas" when telemetry is missing; one investigation per signal.

## 3.1 Tizimlarni boshqarish — `/operations`

- **Now:** counts of assets and systems and the state of the check schedule, with links to inventory, systems,
  monitoring and the activity log. Configuration history is planned.
- **API needed:** `change_tasks` (type, asset, reason, executor, deadline, impact, approval, plan, rollback plan,
  state new / awaiting approval / in progress / verifying / done / cancelled), before and after service checks
  written to the audit, and the approver role.
- **Acceptance:** nothing that touches production runs without a second person's explicit approval; every state
  change is audited.

## 3.2 Blue Team — `/blue`

- **Now:** the incident queue (active, not yet triaged, resolved in 30 days), with links to Incidents, Playbooks,
  MITRE ATT&CK and the activity log. The existing incident workflow, timeline and playbooks stay as they are.
- **API needed:** link incident ↔ alerts ↔ change tasks; evidence attachments stored outside Git; a final report.
- **Acceptance:** triage → investigation → approved response → recovery check → final report; the audit shows
  who closed the incident, when and on what evidence.

## 3.3 Red Team — `/red`

- **Now:** authorizations in force, authorizations awaiting approval and open findings, with links to Scope
  Manager, Systems and Vulnerabilities. A permanent notice says testing starts only inside an approved
  four-eyes authorization and that Nazar creates no exploits and runs no attacks on its own.
- **API needed:** engagements (written authorization, approved assets, scope, window, owners, state), findings
  (asset, severity, safe evidence, business impact, remediation, owner), report import from approved tools, retest.
- **Acceptance:** scope approval → testing → findings → linked fix task → retest. No exploit generation,
  automated attack or autonomous pentest execution.

## Shared states

Every direction page renders: **loading** (server-rendered, so no spinner); **no data** ("Ma’lumot yetarli emas"
with a tooltip saying whether access was refused or the request failed); **no permission** (the forbidden banner
for accounts without an organization); **demo** and **planned** chips with words, not colour alone.
Roles are still checked by the API; the experience mode never changes permissions.
