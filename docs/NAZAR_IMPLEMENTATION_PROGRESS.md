# NAZAR AI Agent Command Center — implementation progress

State of the branch `feat/nazar-agent-command-center` on 30 December 2026. This page says what exists, what is
only named, and what was not done. Counts come from `agent_registry.py`.

## Summary

| | Count |
|---|---|
| Agents in the catalogue | 80 |
| `CONTRACT_TESTED` (handler + unit tests + SQL run by the live suite on CI) | 26 |
| `PLANNED` (ID and manifest only; cannot be started) | 54 |
| `LIVE_VERIFIED` (proven on a real customer source) | **0** |
| Connectors in the catalogue | 56 |
| — with an adapter in this repository (all existed before this branch) | 29 |
| — planned, no adapter code (`UNSUPPORTED` at run time) | 27 |

Built agents: B01, B02, B03, B06, B14, B25, B29, B30 · S01, S04, S11, S12, S15 · R01, R11 · A04, A05, A07 ·
G01, G02, G03, G04, G05, G06, G08, G11. Per-agent detail: [NAZAR_AGENT_COVERAGE](NAZAR_AGENT_COVERAGE.md).

## Done

- Fifth direction in the picker and its own sidebar; the four existing directions are unchanged.
- Agent catalogue with permanent IDs, three-language purposes, scopes, connectors, triggers and a machine-readable
  copy (`docs/agents/agent_registry.json`).
- 26 read-only agents over data Nazar already collects, each answering in the fixed output contract with evidence
  references, in Uzbek, Russian and English.
- Truthful implementation, health and connector statuses computed from real state.
- Task log with state machine, events, idempotency key, cancel, a limit on concurrent runs and 30-day retention.
- Scheduled round every 15 minutes (job `agent_round`).
- Director briefing in eight parts composed by rules, filtered by the reader's rights; question matching.
- Policy gate, proposals, two-person approval, expiry, content digest.
- Emergency stop (resume: administrator only) and operating mode.
- Hash-chained audit log with an integrity check.
- Web pages: overview, Director, agents (cards/table, filters), agent detail with tabs, tasks, task detail,
  connectors, approvals, audit, settings.
- Role rights for the new module `agents` and a `command` workspace switch per person.

## Not done (and not claimed)

- **54 agents have no handler.** They are listed, marked `PLANNED` and refuse to run.
- **No action is ever executed.** There is no executor for blocking, isolating, restarting or changing anything.
  Approved proposals stay `NOT_EXECUTED`.
- **No language model is used** by the Command Center. The briefing and answers are rule-composed. The existing
  AI gateway is untouched and not called.
- **No new connector adapter was written** (FortiGate REST, Cisco, Palo Alto, Wazuh, Elastic, EDR, cloud, AD and
  the rest are catalogue entries marked planned). Nothing was connected to any real device: no credential,
  address, licence or VPN access was provided, so nothing was invented.
- **`supervised` mode behaves like `advisor`.**
- People limited to organizational units cannot use the Command Center yet.
- No voice input and no text-to-speech. The platform's `Permissions-Policy` forbids the microphone; changing a
  security header needs the owner's decision.
- No export of agent results to PDF/DOCX; existing report pages are unchanged.
- Agent-to-agent delegation, retries and waiting states exist in the state machine but are not used.
- The mock API used by web smoke tests has no `/command-center` routes; the Docker browser suites were not run
  for the new pages.

## Next steps, in order of value

1. Connect real sources on the server (syslog from the firewall first) so agents leave `NOT_CONFIGURED`, then
   check each built agent against the real data and promote it to `LIVE_VERIFIED` one by one.
2. Build the planned Blue Team agents that only need existing data (B04 correlation, B05 triage, B07 threat
   intel, B10 vulnerability priority) by reusing the modules named in their `reuse` field.
3. Optional LLM narrative for the Director through the existing AI gateway, with the rule-composed briefing kept
   as the source of facts.
4. First executor, behind the existing approval: one low-risk action (notify owner), with a dry run and rollback.
5. Unit-scoped filtering of agent outputs.
