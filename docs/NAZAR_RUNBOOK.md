# NAZAR AI Agent Command Center — runbook

## Deploying

Nothing new is needed: no new service, container, port, environment variable, secret or dependency.

1. Update the stack as usual ([DEPLOYMENT](DEPLOYMENT.md)). Migration `051_command_center.sql` is applied by the
   `migrate` service and can be applied again safely.
2. The scheduler picks up the job `agent_round` (every 15 minutes) by itself. It can be switched off per
   organization on the timetable page like any other job.
3. Sign in and open **AI Agent Command Center** from the direction picker (`/command`).

After the update every organization starts in `observer` mode with the emergency stop off. Agents whose sources
have no data show `NOT_CONFIGURED`; that is correct until the sources are connected.

## Who sees it

Roles get the `agents` module by default as listed in [NAZAR_SECURITY_MODEL](NAZAR_SECURITY_MODEL.md). To withhold
it from one person: Settings → Access → untick the Command Center workspace. Custom roles need the `agents`
module added by an administrator.

## Daily use

| I want to | Where |
|---|---|
| See what is going on | `/command` and `/command/director` |
| Ask a question | Director page; it lists the questions it understands |
| See why an agent is not ready | `/command/agents/{id}` → reason, and the Connectors tab |
| Run an agent now | Agent page → Run (needs `execute` and the right to view what it reads) |
| See a result and its evidence | `/command/tasks/{id}` |
| Connect a source | `/command/connectors` → the "set up at" link of the connector |
| Propose an action | `/command/approvals` (mode must be `advisor` or `supervised`) |
| Check the audit log is intact | `/command/audit` → integrity |

## Emergency stop

- Stop: `/command/settings` → **Emergency stop**, with a reason. Needs the `approve` right.
- Effect: no agent runs, manually or on schedule, until resumed.
- Resume: administrator only. Read the audit log first.

## Troubleshooting

| Sign | Cause | Action |
|---|---|---|
| Agent `NOT_CONFIGURED`, reason "not built" | It is one of the 26 planned agents; the coverage document names the missing source | None; see the coverage document |
| Agent `NOT_CONFIGURED`, reason names a connector | The source has never delivered data | Connect the source |
| Agent `DEGRADED` | The source's last data is old, or the last run failed | Check the source, open the last task |
| Run answers `409 stopped` | Emergency stop is on | Administrator resumes |
| Run answers `403 no_access` | You may not view the module the agent reads | Ask an administrator |
| Run answers `429 busy` | Too many tasks at once | Wait a moment |
| Task `FAILED` | The error class is on the task page; the full error is in the API log | Report it with the task ID |
| Integrity check fails | An audit entry was changed outside the application | Treat as an incident; keep the database as it is |
| Proposal `DENIED` `observer_mode` | The organization is in observer mode | Administrator changes the mode |

## Attached SOCs and control assessment

| To do this | Go to |
|---|---|
| Register a SOC, site or zone; set its exchange key; import a signed summary | `/command/soc-units` |
| Load the DEMO baseline or write a profile; review, approve, switch on; assign | `/command/policies` |
| See the heatmap and every control with its evidence | `/command/compliance` |
| Assess now; verify statements; decide "not applicable"; export | `/command/audit-continuous` |
| Owners, plans, deadlines, exceptions | `/command/remediation` |
| Trend and corrective-work figures | `/command/soc-effectiveness` |
| The conclusion for the head | `/command/head-report` |

First use, in order: load or write a profile → a second person reviews and approves it → switch it on → register the
units and tie each local one to a part of the organization → assign the profile → activate the units → assess.

| Sign | Cause | Action |
|---|---|---|
| `409 onboarding_incomplete` | Owner, lead, authorization reference, an active profile or (remote) the key is missing | Fill the named gaps |
| `403 own_request` | You asked for it; another person must decide | Ask a colleague with the *approve* right |
| `409 seal_invalid` / "seal broken" | The profile's content is not what was approved | Retire it, approve a new version, investigate who changed it |
| `409 secret_key_missing` | `NAZAR_SECRET_KEY` is not set | Set it (≥ 32 characters) in the deployment's environment; never in Git |
| Control `UNKNOWN`, "unit is not tied…" | A local unit has no part of the organization | Edit the unit and choose one |
| Unit `STALE` | No new verdict inside its freshness window | Local: check job `grc_round`; remote: ask for a new summary |
| Import refused | See the code; nothing of a refused summary is stored | [NAZAR_FEDERATED_SOC_ARCHITECTURE](NAZAR_FEDERATED_SOC_ARCHITECTURE.md) |

## Data kept

Tasks and their events older than 30 days are removed by the scheduled round. Proposals and the audit log are
kept.

## Rollback

Deploy the previous version. The `cc_*` and `grc_*` tables can stay; older code ignores them. Do not drop `cc_audit`.
