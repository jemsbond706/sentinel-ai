# NAZAR AI Agent Command Center — QA report

> This report covers the first 80 agents (commit `c8c368f`, CI green). The catalogue is now 92 with C01–C12:
> see [NAZAR_GRC_QA_REPORT](NAZAR_GRC_QA_REPORT.md) for the current numbers.

Branch `feat/nazar-agent-command-center`, 30 December 2026. Results are from the commands below, run on the
development machine (Windows, no Docker, no PostgreSQL). Nothing here is estimated.

## What was run

| Check | Command | Result |
|---|---|---|
| Python lint | `ruff check sentinel_api tests` | passed |
| Python format | `ruff format --check sentinel_api tests` | passed (207 files) |
| API unit tests | `python -m unittest discover -s tests` (in `apps/api`) | 971 run, 248 skipped, **9 not passing — all nine fail the same way on the base branch on this Windows machine** (see below) |
| — new: registry, policy, handlers | `tests.test_agent_registry`, `test_agent_policy`, `test_agent_handlers` | all pass |
| Web lint | `npm run lint` | passed |
| Web types | `npm run typecheck` | passed |
| Web unit tests | `npm run test:unit` | 144 of 144 pass |
| Web build | `npm run build` | passed |
| Secret scan of new files | pattern search for keys, tokens, private keys, addresses | nothing found; only documentation address ranges |

The nine tests that do not pass locally are not part of this change and fail identically without it:
tests of the activity log files and their chain (`test_activity`, `test_rc_security`), of the document parser
(`test_knowledge`) and of worker shutdown (`test_monitoring`). They depend on POSIX file locking, signals and a
subprocess parser that this Windows machine does not provide. On Linux CI they are expected to pass as before.

## What was NOT run

| Check | Why | Consequence |
|---|---|---|
| **Live PostgreSQL suite** `tests.test_command_center_live` (15 tests) | No database on this machine; skipped locally | **The SQL of the 26 handlers, of the connector states and of the router has never executed here.** It runs on GitHub Actions; until that run is green the SQL is reviewed, not proven. |
| Docker Compose smoke and browser suites | No Docker | The new pages were built and type-checked, not clicked through in a browser. |
| Any real device, feed, model or customer data | None was provided | No agent is `LIVE_VERIFIED`. |

## Independent review

Two reviewers that had not written the code read it (one: SQL against the migrations, security, the live test;
the other: the web pages against the API).

Confirmed by the first: every table, column, enum value, join and parameter count in about 95 SQL statements
matches the schema; every statement is filtered by organization; the plan decision is race-safe; a requester
cannot decide their own proposal; the audit sequence cannot fork.

Found and fixed before publishing:

| # | Finding | Fix |
|---|---|---|
| 1 | `POST /plans` stored the proposal and then answered 500 (a duplicated keyword argument in the log call) | Keyword renamed |
| 2 | Plugin connectors could never leave `NOT_CONFIGURED` (wrong plugin id) | Looked up by manifest id |
| 3 | The integrity check covered only the first 20,000 audit entries | The whole chain is verified page by page; scheduled runs are no longer written to the audit chain (they stay in the task log) |
| 4 | The event stream counted as configured only with a syslog source | An event received this week also counts |
| 5 | A stop during a scheduled round did not stop the rest of that round | The round re-checks before each agent |
| 6 | Power and environment agents ignored alarms on about half the metrics | Metric sets completed |
| 7 | Three agents named records of a module outside their declared scope | Scopes widened (B30, S04, S15, and G11 accordingly) |
| 8 | Two "newest event" queries read a week of rows | Rewritten to use the index; the briefing got the 8-second limit |
| 9 | One live-test assertion could not hold | Corrected |
| 10 | Run button broken on plain HTTP (`crypto.randomUUID`) | Key built with `getRandomValues` |
| 11 | Dictate button could never work: the platform forbids the microphone | Button removed; the security header was not touched |
| 12 | The command center could "stick" to dashboards, Discover and reports and overwrite the remembered workspace | Fixed, with tests |
| 13 | People who may stop the agents (approve right) saw the control disabled | Fixed |
| 14 | A raw key shown on the Director page; wrong agent filter pattern; Cancel shown to readers; missing error text | Fixed |

Known and left open (none blocks the four existing directions):

- A run that commits in the same instant as an emergency stop can finish (it only reads).
- A task whose process dies mid-run stays `RUNNING`; agent G01 reports it, nothing reaps it yet.
- A proposal made in `advisor` mode can still be approved after a switch back to `observer`. Nothing is executed
  either way.
- The audit and proposals lists need only the `agents` view right, not the platform's `audit` right.
- The scheduled round's 90-second budget is not derived from the job's own timeout.
- Migration 051 re-validates one constraint on `memberships` at every start (as migrations 023 and 041 do).
- Pages borrowed into the command menu (incidents, briefings, evidence, knowledge) link onward into the
  workspace they belong to.
- Inline confirmations on the settings page do not move keyboard focus.
- Whether the read endpoints stay within the statement limit on a very large organization is untested.

## Acceptance against the request

| Requirement | State |
|---|---|
| Fifth direction; four existing ones unchanged | Done; existing unit and web tests pass unchanged |
| 80 agents with permanent IDs and manifests | Done |
| Every agent with a real handler | **Not done: 26 of 80** |
| Truthful statuses, no invented connections | Done |
| Policy gate outside any model, approval by a second person | Done; nothing is executed |
| Emergency stop, audit chain | Done |
| Director briefing in eight parts | Done by rules; no model narrative |
| Connectors to real equipment | **Not done: no access was provided** |
| Documents and machine-readable registry | Done |
