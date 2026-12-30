# NAZAR AI Agent Command Center — architecture

The Command Center is the **fifth direction** of Nazar, next to System Monitoring, Blue Team, Red Team and
AI Center. The four existing directions, their routes, data and permissions are unchanged. It is a catalogue of
92 functional agents with permanent IDs (80 in five groups plus the twelve GRC agents C01–C12), a task log, a rule-based Director briefing, a policy gate with two-person
approval, an emergency stop and a hash-chained audit log.

What it is **not** yet is said in [NAZAR_IMPLEMENTATION_PROGRESS](NAZAR_IMPLEMENTATION_PROGRESS.md): 66 of 92 agents
have handlers, nothing is executed on any device, and no language model writes any of the text.

## Parts

| Part | File | What it holds |
|---|---|---|
| Catalogue | `apps/api/sentinel_api/agent_registry.py` | 92 agents (ID, group, purpose in uz/ru/en, scopes, connectors, triggers, schedule, status), the connector catalogue, input/output schema. `manifest()` is written to `docs/agents/agent_registry.json`; a test fails when they differ. |
| Attached SOCs and control assessment | `grc.py`, `grc_policy.py`, `grc_checks.py`, `grc_store.py`, `grc_agents.py`, `grc_words.py` | The registry of attached SOCs, versioned control profiles, the read-only assessment engine, corrective actions, exceptions, signed summaries and agents C01–C12. See [NAZAR_FEDERATED_SOC_ARCHITECTURE](NAZAR_FEDERATED_SOC_ARCHITECTURE.md) and [NAZAR_CONTINUOUS_COMPLIANCE](NAZAR_CONTINUOUS_COMPLIANCE.md). |
| Handlers | `agent_handlers.py` | For each built agent a pair `read(c, org, start, end)` (SQL only) and `judge(data, start, end)` (pure function, unit-tested). |
| Words | `agent_words.py` | Every sentence an agent can say, as `code -> (uz, ru, en)`. Outputs are stored as codes and parameters and rendered at read time, so one stored result reads in three languages and no stored text can carry an instruction. |
| Connector states | `agent_connectors.py` | Computes each connector's state from what actually arrived, per organization. |
| Policy | `agent_policy.py` | Modes, allowed actions, protected targets, task state machine, plan digest, approval rules, audit chain. No I/O. |
| Director | `agent_director.py` | Collects the latest outputs the reader may see and composes the eight-part briefing; matches a question to a known intent. |
| API | `command_center.py` | Router `/command-center`, the task runner and the scheduled round. |
| Schema | `migrations/051_command_center.sql` | `cc_control`, `cc_agent_settings`, `cc_tasks`, `cc_task_events`, `cc_plans`, `cc_audit` (row-level security per organization, like every other table). |
| Web | `apps/web/app/[locale]/(app)/command/**`, `app/intel/command*.tsx` | Overview, Director, Agents, agent detail (tabs), Tasks, Connectors, Approvals, Audit, Settings. |

## How one run works

1. `POST /command-center/agents/{id}/runs` (or the scheduled round, every 15 minutes) checks, in this order:
   the agent exists, has a handler, the emergency stop is off, the agent is enabled, the caller may **view every
   module the agent reads**, and fewer than the allowed number of tasks are running.
2. A task row is created (`QUEUED`), with an optional idempotency key: the same key returns the same task.
3. The handler's `read` runs in a `READ ONLY` transaction with an 8-second statement timeout, filtered by `org_id`.
   An agent cannot write, and it has no network access: it only reads Nazar's own tables.
4. `judge` turns the rows into an output with the fixed contract: `status` (`ok` or `evidence_insufficient`),
   `severity`, `confidence`, `summary`, `facts`, `hypotheses`, `missing_data`, `recommendations`,
   `proposed_actions` (always empty today), `evidence_refs`. Every fact points at the records it came from.
   When the source is silent the agent says it does not know; it never fills the gap.
5. The task becomes `SUCCEEDED` or `FAILED`, events are appended to `cc_task_events`, and a run started by
   a person is written to the audit chain.

Task states used today: `QUEUED → RUNNING → SUCCEEDED | FAILED | TIMED_OUT | CANCELED`. The state machine in
`agent_policy.TRANSITIONS` also names `RETRYING`, `WAITING_INPUT`, `WAITING_APPROVAL`, `SKIPPED` and `BLOCKED`
for later use; any transition outside it is refused.

A task that timed out or lost its database connection is tried once more inside the same task (two attempts at
most, event `retrying`); it stays `RUNNING` meanwhile. A scheduled round runs its agents in the order of
`agent_policy.queue`: watching agents (B, S), assessing agents (R, A), control assessment (C), command agents (G)
last, and within a rank the one that waited longest.

## Truthful statuses

- **Implementation** (per agent, fixed in code): `PLANNED`, `IMPLEMENTED`, `CONTRACT_TESTED`, `LIVE_VERIFIED`.
- **Health** (per agent and organization, computed): `READY`, `DEGRADED`, `OFFLINE`, `NOT_CONFIGURED`, `DISABLED`.
  A planned agent is always `NOT_CONFIGURED`; an agent whose connector has no data is `NOT_CONFIGURED`;
  with the emergency stop on, no agent is `READY`.
- **Connector** (per organization, computed): see [NAZAR_CONNECTOR_MATRIX](NAZAR_CONNECTOR_MATRIX.md).

Nothing is marked connected, ready or completed because a name was registered.

## The Director (G11)

`GET /command-center/director/briefing` returns eight sections in a fixed order: overall picture, confirmed risks,
hypotheses, actions done, open tasks, what is not visible, proposals waiting for approval, sources. It is composed
by rules from the latest stored outputs of fifteen agents (`agent_handlers.BRIEFING`) — the response says
`"mode": "rules"`. Outputs of agents whose modules the reader may not view are left out and named in `hidden`.

`POST /command-center/director/ask` matches the question (Uzbek, Russian or English) against a small list of
intents with regular expressions and answers with the matching sections. Text it does not recognise gets
`understood: false` and a list of questions it can answer. The question is never executed, sent to a model or
stored as an instruction.

## API

All routes are under `/command-center`, need the `agents` module and are limited to the caller's organization.

| Method and path | Right | Purpose |
|---|---|---|
| `GET ""`, `/agents`, `/agents/{id}`, `/tasks`, `/tasks/{id}`, `/connectors`, `/plans`, `/audit`, `/audit/integrity`, `/director/briefing` | view | Read |
| `POST /director/ask` | search | Ask the Director |
| `POST /agents/{id}/runs`, `POST /tasks/{id}/cancel`, `POST /plans` | execute | Start or cancel a task, propose an action |
| `POST /plans/{id}/decision`, `POST /control/stop` | approve | Decide a proposal, emergency stop |
| `PUT /agents/{id}`, `POST /control/resume`, `PUT /control/mode` | configure | Enable/disable an agent, resume, change mode |

## Adding an agent

1. Change its entry in `agent_registry.py` from `PLANNED` (keep the ID).
2. Add `read`/`judge` to `agent_handlers.HANDLERS` and its sentences to `agent_words.W` in three languages.
3. Add unit tests for `judge` and let the live suite run its SQL.
4. Regenerate `docs/agents/agent_registry.json` and the two generated documents.
