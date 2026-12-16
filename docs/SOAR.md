# SOAR — automation centre

`/<locale>/automation` (Blue Team → Response). One place for everything that runs on its own:

| Part | What it shows |
|---|---|
| KPIs | active rules, runs in 24 h, runs waiting for approval, failed runs in 7 days |
| Waiting for a person | block proposals, scope drafts, new incidents, unacknowledged device alerts, open AI threats, pentest findings to confirm, each linking to its page |
| Connected systems and devices | inventory devices, collector agents online, log sources sending, Telegram chats, AI assistant, AI Firewall mode, AI agent activity, web checks; grey ones link to where they are set up |
| Rules | the organization's rules, five ready-made templates (one click), a custom-rule form |
| What automation did | the last 30 runs with every step, its result and the incident |

## Rules

"When **trigger** at **severity** or worse (and, for attacks, at least **N events** from one address in 15 minutes),
do **steps**." Up to 50 rules per organization; administrators change them, members read them.

| Trigger | Subject (one run per rule and subject) | Allowed steps |
|---|---|---|
| `attack` — firewall/IDS attack events | attacker address, per day | incident, enrich, playbook, notify, propose_block |
| `device_down` — a monitoring alert opens | the alert | incident, playbook, notify |
| `incident` — a new incident | the incident | playbook, notify |
| `ai_threat` — an AI Firewall event | the event | incident, playbook, notify |

Steps:
- **incident** opens an incident with the evidence, or reuses the open one for the same subject (also the AI agent's).
- **enrich** looks the address up in the downloaded blocklists and stored intelligence (no network call).
- **playbook** starts a response playbook on the incident.
- **notify** writes a security event to the activity log; high and critical incidents reach Telegram as before.
- **propose_block** prepares a block proposal for a public, non-benign attacker address. An administrator approves it
  on `/agents`, applies the vendor commands and marks it applied. Internal addresses are never proposed.

A failing step does not stop the others; the run is then "partly done". `POST /automation/preview` dry-runs a rule
on the last 24 hours without writing anything.

## Safety

Rules act inside Nazar only. Nazar never logs in to a device and holds no device credentials; anything that changes a
device waits for a person (the AI agent's tier 2, `SIEM_AND_AI_AGENT.md`). Every rule change is in the activity log.

## API

`GET /automation`, `POST /automation/rules`, `POST /automation/rules/{id}/enabled`, `DELETE /automation/rules/{id}`,
`POST /automation/preview`. Tables `automation_rules`, `automation_runs` (migration 029). The analyzer worker
evaluates the rules after the AI agent's correlation (`agent.run_once`).

Tests: `apps/api/tests/test_automation.py`, `apps/web/scripts/secops-browser.mjs`.
