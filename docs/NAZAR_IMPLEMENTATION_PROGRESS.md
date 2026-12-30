# NAZAR AI Agent Command Center — implementation progress

State of the branch `feat/nazar-agent-command-center` on 30 December 2026. This page says what exists, what is
only named, and what was not done. Counts come from `agent_registry.py`.

## Summary

| | Count |
|---|---|
| Agents in the catalogue | 92 |
| `CONTRACT_TESTED` (handler + unit tests + SQL run by the live suite on CI) | 66 |
| `PLANNED` (ID and manifest only; cannot be started) | 26 |
| `LIVE_VERIFIED` (proven on a real customer source) | **0** |
| Connectors in the catalogue | 57 |
| — with an adapter in this repository (29 existed before this branch; `control_assessment` is Nazar's own engine) | 30 |
| — planned, no adapter code (`UNSUPPORTED` at run time) | 27 |

Built agents: B01, B02, B03, B06, B14, B25, B29, B30 · S01, S04, S11, S12, S15 · R01, R11 · A04, A05, A07 ·
G01, G02, G03, G04, G05, G06, G08, G11 · C01–C12.
Second batch (28): B04, B05, B07, B16, B17, B18, B19, B21, B24, B26, B27, B28 · S02, S08, S09, S10, S14 ·
R03, R04, R10, R12 · A01, A02, A06, A09 · G07, G09, G10. Per-agent detail: [NAZAR_AGENT_COVERAGE](NAZAR_AGENT_COVERAGE.md).

## Done

- Fifth direction in the picker and its own sidebar; the four existing directions are unchanged.
- Agent catalogue with permanent IDs, three-language purposes, scopes, connectors, triggers and a machine-readable
  copy (`docs/agents/agent_registry.json`).
- 66 read-only agents (54 over data Nazar already collects, 12 over the control assessment's own results), each answering in the fixed output contract with evidence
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
- Attached SOCs and continuous control assessment (`/command-center/grc`, migration 052): registry
  organization → SOC → site → zone with onboarding and offboarding; versioned control profiles reviewed and approved
  by a second person and sealed; 15 built-in read-only checks; nine verdicts; the A/F/U score with N/A on a zero
  denominator; corrective actions closed only by a fresh PASS; time-bound exceptions that never change a verdict;
  HMAC-signed verdict-only summaries for remote units; a rule-composed conclusion for the head; an OSCAL-like export;
  hourly job `grc_round`. Seven new pages plus a control detail page. Agents C01–C12.
- Role rights for the new module `agents` and a `command` workspace switch per person.

## Not done (and not claimed)

- **No real SOC is attached and no control was verified on a real site.** Units, profiles and results in tests are
  synthetic; the shipped baseline is marked DEMO and is not a regulatory profile. 18 of its 33 controls are manual.
- **No certificate, audit opinion or legal conclusion** is produced, and no standard's text is stored.
- **26 agents have no handler**, each for a named missing data source ([NAZAR_AGENT_COVERAGE](NAZAR_AGENT_COVERAGE.md)). They are listed, marked `PLANNED` and refuse to run.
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
