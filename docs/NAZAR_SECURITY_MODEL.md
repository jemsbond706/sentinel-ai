# NAZAR AI Agent Command Center — security model

Scope: the routes under `/command-center` and the tables `cc_*`. The platform's own rules are in
[SECURITY](SECURITY.md); nothing there is changed or replaced, including authentication and the second factor.

## Principles

1. **Read-only agents.** A handler runs inside a `READ ONLY` transaction with a statement timeout. No agent
   holds a credential, opens a socket, runs a command or calls a model.
2. **The policy gate is code, not a model.** `agent_policy.py` decides; it has no I/O and no prompt.
3. **Nothing is executed.** There is no executor. An approved proposal stays `execution = NOT_EXECUTED`, and the
   interface says so. Approval records a decision; a person carries it out by the existing procedures.
4. **Untrusted data stays data.** Logs, device names, titles and feed content reach an output only as parameters
   of a fixed sentence (`agent_words`) or as a reference to a record. They are never interpreted, and the web
   renders them as text.
5. **Unknown is said, not guessed.** A silent source gives `evidence_insufficient`, not "no threats".

## Access

- Module `agents`, default deny. Roles and rights are in `permissions._COMMAND`; guests have none.
- A separate workspace name `command` lets an administrator give or withhold the Command Center per person,
  like the four existing workspaces.
- **Seeing an agent's result needs the right to view every module it reads.** A red-team member can open the
  Command Center but not a SIEM agent's output, tasks or its lines in the briefing.
- Running an agent needs `execute` **and** that same view right (`403 no_access`).
- People limited to organizational units are refused for now: agent outputs are organization-wide and are not
  yet filtered by unit.
- Every statement is filtered by `org_id`, and row-level security is enabled on every `cc_*` table. Another
  organization's task, plan or audit entry answers `404`.

## Modes and proposals

| Mode | Proposals |
|---|---|
| `observer` (default) | Refused: `observer_mode`. Agents only report. |
| `advisor` | A person may file a proposal; it waits for a second person. |
| `supervised` | Same as `advisor` today. Reserved for the time an executor exists. |

A proposal (`POST /plans`) is checked before it is stored: known action only (`agent_policy.ACTIONS`), a
well-formed target, and never a protected one — private, loopback, link-local, multicast and reserved addresses
cannot be a block target. The plan stores a SHA-256 digest of its content.

A decision (`POST /plans/{id}/decision`) is refused when the decider is the requester (`own_request`), lacks the
`approve` right, the plan has expired (4 hours), was already decided, or its content no longer matches the
digest (`digest_mismatch`).

## Emergency stop

`POST /control/stop` (right: approve) stops every agent of the organization at once: manual runs answer
`409 stopped`, the scheduled round skips the organization, and no agent is shown as ready. Stopping is
deliberately easier than resuming: **only an administrator** (`configure`) can resume.

## Audit

Every run started by a person, every proposal, decision, stop, resume, mode change and agent switch is appended to `cc_audit`. Each entry
carries the SHA-256 of the previous one; entries are written under a per-organization advisory lock so sequence
numbers cannot fork. Scheduled runs are recorded in the task log, not in the chain. `GET /audit/integrity` recomputes the chain and names the first broken entry. `cc_audit`
and `cc_task_events` are append-only for the API's database role.

## Attached SOCs and control assessment

- **Read-only engine.** Checks are a fixed list in code; a profile can only name one and set its bounded numbers.
  There is no field that could carry a command, script or query. The engine runs in a read-only transaction with a
  statement timeout and reaches no device. No language model takes part and none can change a verdict.
- **Two people.** A profile is reviewed and approved, a manual statement verified, "not applicable" decided and an
  exception decided by a person other than the one who asked (`403 own_request`).
- **Sealed profiles.** Approval puts an HMAC (key derived from `NAZAR_SECRET_KEY`) on the profile's digest; content
  changed later cannot be switched on and is reported.
- **Append-only results.** `grc_results` and `grc_sync` are insert-only for the API's database role. Limit: their
  foreign keys cascade from runs, assignments and units, which that role may delete; no code path deletes those rows
  (units are offboarded, assignments withdrawn), but the database itself does not forbid it.
- **Tenant and scope.** Row-level security per organization; a person limited to parts of the organization gets
  filtered, read-only views and never organization-wide controls.
- **Evidence.** A result names records by kind and id; a piece of evidence is shown only to a reader who may
  open the module its record belongs to; the rest is counted as hidden.
- **Data minimisation between installations.** A signed summary carries verdicts and times only; extra fields are
  refused. Per-unit exchange keys are stored encrypted and shown once. Nazar never bridges an isolated zone.
- **Honest wording.** Unknown, stale and manual are never counted as passed; an accepted risk stays a failed control;
  the conclusion and the export state that they are not a certificate.

## Known limits

- The chain detects a change; it does not prevent one by a database superuser. Export it off the server for
  stronger evidence.
- No rate limit beyond the limit on concurrently running tasks and the platform's own body and request limits.
- SQL of the handlers is verified by the live suite on CI with synthetic data, not on a customer database.
- There is no voice input or output. The platform forbids the microphone to every page
  (`Permissions-Policy: microphone=()`), and that header was left as it is.
