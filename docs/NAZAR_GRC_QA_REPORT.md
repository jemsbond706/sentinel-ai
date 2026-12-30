# NAZAR attached SOCs and control assessment — QA report

Branch `feat/nazar-agent-command-center`, 30 December 2026. Results of commands actually run on the development
machine (Windows, no Docker, no PostgreSQL). Nothing is estimated. CI results are reported with the commit, not here.

## What was run

| Check | Command | Result |
|---|---|---|
| Python lint / format | `ruff check sentinel_api tests`, `ruff format` | passed (217 files) |
| API unit tests | `python -m unittest discover -s tests` (in `apps/api`) | 1096 run, 254 skipped, **9 not passing — the same nine Windows-only tests that fail on the base branch** (activity log files, document parser subprocess, worker signal) |
| — rules | `tests.test_grc_policy` | 40 tests pass: verdicts, manual statements, score formulas incl. zero applicable and zero decided, corrective-action lifecycle, exceptions, profile validation and seal, units, signed summaries and every refusal |
| — checks | `tests.test_grc_checks` | 35 tests pass: PASS, FAIL and UNKNOWN/STALE for each of the 15 checks, read-only SQL shape |
| — agents | `tests.test_grc_agents` | 44 tests pass: C01–C12, ordinary, empty and bad cases, output contract |
| — catalogue | `tests.test_agent_registry`, `test_agent_handlers` | pass: 92 IDs, 38 built, C01–C12 each with handler, manifest and tests |
| Web lint, types | `npm run lint`, `npm run typecheck` | passed |
| Web unit tests | `npm run test:unit` | 161 of 161 pass (16 new in `scripts/grc.test.mjs`) |
| Web build | `npm run build` | passed; the eight new routes are in the route table |

## What was NOT run locally

| Check | Why | Consequence |
|---|---|---|
| `tests.test_grc_live` (PostgreSQL) | No database here | **The SQL of the engine, the checks, the API and migration 052 has not executed on this machine.** It runs on GitHub Actions; see the commit's CI result. It covers: two synthetic SOCs, two sites, two zones judged apart; isolation of scoped people and of another organization; counts equal across overview, list, run summary, conclusion and export; decisions by a second person; exceptions never changing a verdict; closing only by a fresh PASS and reopening; emergency stop; append-only results; signed summaries and every refusal; offboarding. |
| Browser | No Docker, no running stack | The pages were built, type-checked and unit-tested, **not clicked through**. |
| A real SOC, device or regulator profile | None was provided | Nothing is `LIVE_VERIFIED`. All units and profiles in tests are synthetic. |
| OSCAL schema validation | Not attempted | The export is OSCAL-like and says so. |

## Independent reviews

Three separate passes besides the author's own.

1. **Unit-test author (checks and agents)** found and fixed five defects: a dead data-centre source read as PASS (now
   `STALE`); C01, C02, C03, C04–C10 and C12 answering "insufficient" with nothing named as missing or with high
   confidence.
2. **Web author** reported nine contract gaps; none blocks a page. Not built: a list of waiting "not applicable"
   requests (they are decided on the control's page).
3. **Backend reviewer (SQL, rights, invariants)** found no assertion of the live test that should fail, and these, all
   acted on:

| Finding | Action |
|---|---|
| A signed summary could carry another unit's verdicts | Fixed: `409 wrong_scope`; test added |
| The scheduled job's database role cannot read second-factor records and would overwrite that control with ERROR hourly | Fixed: what the role cannot read it does not judge; the last result stands and then reads STALE. Granting the right is left to the owner |
| Profile content changed in the database was not detected at assessment time | Fixed: the seal is re-checked on every assessment (`profile_seal_broken`) |
| An approved "not applicable" closed a corrective action as "verified" | Fixed: only a PASS closes; test added |
| A decision was possible when the requester's account no longer existed | Fixed: `409 requester_gone` |
| A person limited to some units could read every profile, drafts and names included | Fixed: only profiles in force on their units, no names |
| Corrective actions of withdrawn assignments were listed as open | Fixed |
| Editing a corrective action blanked fields not sent | Fixed |
| Database error during "assess now" gave a raw 500 | Fixed: 503 |
| Reviewer and approver of a profile may be the same second person | Kept, documented (two-person rule) |
| Result history could be removed through cascading deletes of parents | Not changed; documented as a limit |
| Signed-summary export needs *configure*, not *export* | Kept, documented |
| Emergency stop does not stop decisions or imports | Documented |

Also fixed after review: a word code shared with the connector catalogue (`reason.not_configured`) and an import order
that only worked one way round.

## Acceptance against the request

| Requirement | State |
|---|---|
| 92 agents with permanent IDs; C01–C12 with handler, manifest, scoped input/output, UI and tests | Done (C agents read assessment results; none executes anything) |
| Old 80 preserved | Done; their tests pass unchanged apart from the totals |
| Registry organization → SOC → site → zone, onboarding/offboarding, number not fixed | Done; systems/devices are the existing inventory, tied by part of the organization |
| Central view vs local view; offline SOC never "healthy" | Done |
| Signed export/import, data minimisation, no bridging | Done with a shared key per unit (HMAC); no asymmetric signatures, no automatic transport |
| Seven pages + control detail | Built; not exercised in a browser |
| Versioned profiles, lifecycle, no standard text, no certificate | Done; one DEMO baseline shipped |
| 26 control domains | The DEMO baseline has a control in each; **15 controls are automated, 18 manual** |
| Nine verdicts, dispositions, score with N/A | Done |
| CAPA, exceptions with a second person and expiry | Done; expiry is shown and stops counting — **no alert is sent** |
| 24/7 schedule | Hourly job; no per-control schedules |
| Head's conclusion with honest wording | Done, rule-composed, no language model |
| OSCAL-like export | Done, not schema-validated |
| W11–W22 workflows as automated end-to-end flows | **Partly**: covered as API sequences in the live test; there are no separate workflow objects |
| Notifications on critical FAIL / silent SOC | **Not built** |
| Verified on a real SOC | **Not done** |
