# NAZAR stage 3 QA report (international SOC readiness task)

Branch `feat/nazar-agent-command-center`, code state `a2711e0` (base of this stage: `e56a342`). Nothing was merged,
force-pushed, deployed or written to `main`. No real device, customer system or paid service was touched; every test
uses synthetic rows.

Status labels: IMPLEMENTED (code exists) · CONTRACT_TESTED (unit tests on synthetic data, SQL run on CI PostgreSQL) ·
LOCAL_VERIFIED (run on the developer machine) · PARTIAL · PENDING · REAL_VERIFICATION_REQUIRED.

## 1. Existing errors

| Requirement | Status | Evidence |
|---|---|---|
| CI 52714102399, `test_grc_live.py:486` | CONTRACT_TESTED | The test now parses the JSON and checks every sentence of the report for an unfilled placeholder; not removed, not skipped. Green on CI from `88b1991`. |
| C01–C12 assertions after that line | CONTRACT_TESTED | Same test runs to its end on CI (`f02def9`, `fc5d132`, `a2711e0`: api job success). |
| Migration 052 on synthetic PostgreSQL | CONTRACT_TESTED | CI applies all migrations to PostgreSQL 16 before the live suites. No migration was added after 052. |
| Required integration tests, zero skip | CONTRACT_TESTED | The CI step fails on any skip; it passed. Locally these suites are skipped (no PostgreSQL on the machine). |

## 2. The 92 agents

**66 CONTRACT_TESTED, 26 PLANNED, 0 LIVE_VERIFIED** (was 38 / 54).

| Group | Built | Planned |
|---|---|---|
| Blue B01–B30 | 20 | 10 |
| System S01–S15 | 10 | 5 |
| Red R01–R12 | 6 | 6 |
| AI A01–A12 | 7 | 5 |
| Command G01–G11 | 11 | 0 |
| GRC C01–C12 | 12 | 0 |

Per built agent: own ID and task, declared modules and connectors, a read-only `read` (organization in every query,
read-only transaction, 8 s statement timeout) and a pure `judge`, evidence references with freshness, `missing_data`
and `evidence_insufficient` when there is nothing to stand on, FAILED / TIMED_OUT states, idempotency key, one bounded
retry, enable/disable and organization-wide stop, RBAC by the modules it reads, row-level tenant isolation, audit of
manual runs, fixture tests of its own, and its SQL run by the scheduled round on CI.

Not done: no agent is verified on a real source (REAL_VERIFICATION_REQUIRED for all 66). The 26 planned agents have no
stored data to read; each missing source is named in [NAZAR_AGENT_COVERAGE](NAZAR_AGENT_COVERAGE.md). A per-agent
"pause" distinct from disable does not exist. Site/zone isolation below the unit level exists only in the GRC registry.

## 3. Orchestration

| Requirement | Status | Note |
|---|---|---|
| Queue and priority | CONTRACT_TESTED | Round order: watching agents, assessing agents, control assessment, command agents last; longest-waiting first. Tasks still run in the round, not in a separate worker queue. |
| Bounded retry, idempotency | CONTRACT_TESTED | Two attempts at most, only for timeouts and lost connections; same key is the same task. |
| Failed/silent agent detection | CONTRACT_TESTED | Agent A06; schedule watchdog (existing). |
| Independent verification | PARTIAL | G06 reviews other agents' outputs; `second_look` re-reads rule conclusions. No verifier step per task. |
| Task distribution by a Director | PARTIAL | The Director composes answers from agents; it does not assign tasks. |
| Human approval, no automatic change | CONTRACT_TESTED | Plans need a second person; execution is always `NOT_EXECUTED`. |
| Reject conclusions without evidence | CONTRACT_TESTED | `evidence_insufficient`. |
| Rule fallback when the model is down | CONTRACT_TESTED (existing) | Agents are rule/SQL based and need no model. |
| Shared model resource | CONTRACT_TESTED (existing) | Gateway semaphore `AI_MAX_CONCURRENT`; no per-tenant quota. |
| 24/7 scheduler and watchdog | CONTRACT_TESTED (existing) | `schedule.py`, `schedule_watchdog.py`. No worker heartbeat. |

## 4. Connectors

57 in the catalogue: 30 with adapters, 27 planned. **0 LIVE_VERIFIED.** The seven states `NOT_CONFIGURED`, `CONNECTED`,
`DEGRADED`, `STALE`, `ERROR`, `UNSUPPORTED`, `DISABLED` are now the only ones (CONTRACT_TESTED; the SQL behind them runs
on CI). Matrix: [NAZAR_CONNECTOR_MATRIX](NAZAR_CONNECTOR_MATRIX.md).

| Integration | Status |
|---|---|
| FortiGate syslog, Cisco ASA/FTD syslog, generic SIEM formats (CEF, LEEF, ECS, OCSF, Splunk, Graylog) | CONTRACT_TESTED (parsers, existing) |
| SNMPv3, Modbus (read only), Redfish (GET only), NUT, UPS/PDU/cooling | CONTRACT_TESTED (existing) |
| Zabbix, Prometheus, Elasticsearch/OpenSearch pull drivers | IMPLEMENTED; their tests need real servers — REAL_VERIFICATION_REQUIRED |
| Wazuh, Grafana, osquery, Falco, Microsoft alerts (push webhooks) | CONTRACT_TESTED by plugin samples only (thin) |
| FortiGate REST, VMware vCenter, NetFlow/IPFIX, AD/LDAP events, Cisco APIs, outbound SOAR/ticketing | PENDING (no adapter) |

No new adapter was written in this stage.

## 5. Artex AI

PENDING. The product, its official source, version and licence are not identified; the owner will send the link.
Nothing was guessed, installed or measured. No model resource figures exist. Known facts about the gateway: providers
`ollama` and `mock` only; no external or cloud fallback exists (`external` is refused in configuration); an
OpenAI-compatible provider is not built.

## 6. Remote SOC / MSSP

| Requirement | Status |
|---|---|
| Independent organizations, row-level isolation | CONTRACT_TESTED (existing live tests) |
| Units per organization; SOC → site → zone registry | CONTRACT_TESTED (GRC registry) |
| Incident triage, cases, shift handover | CONTRACT_TESTED (existing) |
| Daily/weekly/monthly reports | CONTRACT_TESTED (existing drafts) |
| SLA timers, MTTD/MTTA/MTTR | PARTIAL — no per-customer SLA contract or SLO report |
| Escalation to on-call | PARTIAL — a timestamp only; no rota, nothing is sent |
| Organization onboarding | PARTIAL — create/rename by the platform operator; no wizard |
| Organization offboarding | PENDING |
| Customer dashboard, provider-side cross-organization view | PENDING |
| One-command synthetic multi-organization pilot seed | PENDING |

## 7. Commercial readiness

| Requirement | Status |
|---|---|
| Four packages, configurable features and limits, no prices | IMPLEMENTED + unit tested; contents are a draft for the owner |
| Offline licence manifest (Ed25519, no network) | CONTRACT_TESTED (8 unit tests); `GET /license` |
| Enforcement by package | PENDING (owner decision) |
| Billing, paid service | Not built, by instruction |
| UZ/RU/EN interface | CONTRACT_TESTED (existing; new words in three languages) |
| User, operator, admin and onboarding guides in three languages | PENDING (documentation is mostly English) |

## 8. Regression

| Check | Result |
|---|---|
| API unit suite (local, Windows) | 1247 run, 254 skipped (suites that need PostgreSQL/Redis), 4 failures + 5 errors — the same nine Windows-only cases as before this work (file locking, signals, subprocess parser) |
| `ruff check`, `ruff format` | clean |
| Web lint, typecheck | clean |
| Web unit tests | 161 passed, 0 failed, 0 skipped |
| CI `a2711e0` (run 52742278182) | all four jobs success: api (live PostgreSQL suites, zero skip), web, dependencies (Trivy, SBOM as a CI artifact), compose (smoke and browser suites) |
| CI `e195573` (docs only, run 52745326609) | api, web, dependencies success; compose **failed** once in `knowledge-smoke.mjs`: `POST /auth/login` answered 429 (sign-in throttle). The code is identical to `a2711e0`, where it passed; treated as a timing flake of that existing test and recorded here, not hidden. |
| Five workspaces, dashboard builder, search, backup/restore, responsive | Covered by the existing CI compose/browser suites; not changed in this stage |
| Accessibility | PARTIAL — contrast checks only |
| SBOM / dependency inventory | Generated on CI each run; no dependency was added. No licence allow/deny gate exists. |

## 9. Risks and limits

- Nothing here is proven on real equipment or real traffic.
- Freshness windows and severity thresholds in the new agents are engineering choices, not customer-approved values.
- Several new agents answer a narrower question than their name; each says so in `missing_data` (list in the coverage document).
- A round runs agents one after another inside 90 seconds; with 65 scheduled agents a slow database leaves the lowest
  ranks for the next round.
- Package contents and limits are placeholders until the owner decides.

## 10. Pilot readiness

Suitable for an **internal demonstration on synthetic data**. Not ready for a customer pilot: missing offboarding,
provider view, pilot seed, on-call notification, guides in three languages, and any real-source verification.
