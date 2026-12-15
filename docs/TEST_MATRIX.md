# Test matrix

Results of the Stage 1 run on 2026-12-06 (isolated `sentinel-qa` stack, `AI_PROVIDER=mock`).

| Suite | Command | Scope | Result |
|---|---|---|---|
| API unit | `PYTHONPATH=../../services/ai-gateway python -m unittest discover -s tests` (in `apps/api`) | Auth, inventory, monitoring, worker resilience and shutdown, headers, RAG, knowledge | 54 passed |
| Gateway unit | `python -m unittest discover` (in `services/ai-gateway`) | Ollama and mock adapters, config, queue | 13 passed |
| Python lint | `ruff check apps/api services/ai-gateway` | — | Pass |
| Python dependencies | `pip-audit -r apps/api/requirements.txt` | — | No known vulnerabilities |
| Web lint / types | `npm run lint`, `tsc --noEmit` | — | Pass |
| Web unit | `npm run test:unit` | Origin check, i18n parity, preferences, metrics | 19 passed |
| Web build | `npm run build` | — | Pass |
| Inventory smoke | `node --test scripts/inventory-smoke.mjs` | CRUD, discovery, topology, RBAC | Pass |
| Monitoring smoke | `scripts/monitoring-smoke.mjs` | Scheduler, alerts, acknowledge | Pass |
| Collector smoke | `scripts/collector-smoke.mjs` | Mock ICMP/SNMPv3 policy | Pass |
| Browser | `npm run test:browser` (Chromium) | Sign-in, dashboards, modes, themes, overflow, knowledge UI | 18 passed |
| Knowledge smoke | `scripts/knowledge-smoke.mjs` | Upload, isolation, RAG citations, injection, delete | Pass |
| Security smoke (new) | `scripts/security-smoke.mjs` | Authn on all routes, RBAC, IDOR, injection, XSS, limits, discovery scope, logout, headers, CORS | 11 passed |
| Fault injection (manual) | `docker compose stop/kill` on the QA stack | PostgreSQL, Redis, collector | See `QA_AUDIT.md` §5 |
| `smoke.mjs` | `npm run test:smoke` | Fresh-account sign-in | Not re-run in this stage (runs in CI before memberships are assigned) |

Not covered yet: load tests, backup/restore, real devices, TLS, container image scanning, live model
regression. See `KNOWN_LIMITATIONS.md`.

## Later increments (2026-12-06, fresh `sentinel-qa` stack)

| Suite | Result |
|---|---|
| API unit (incl. `test_activity.py` 13, `test_scope.py` 15) | 84 passed |
| Web unit (incl. logs and scope copy parity) | 21 passed |
| Browser (`browser.mjs`, `experience.mjs`, `knowledge-browser.mjs` incl. activity log and Scope Manager) | 20 passed |
| `logs-smoke.mjs` | Pass |
| `scope-smoke.mjs` (two real administrators for four-eyes) | Pass |
| Inventory, monitoring, collector, knowledge, security smoke | Pass |
| 320 px overflow scan over 10 pages | No horizontal page scroll |

## Security operations increment (2026-12-06, fresh `sentinel-qa` stack)

| Suite | Result |
|---|---|
| API unit (incl. `test_incidents.py` 15: MITRE catalogue, playbooks, transitions, CVSS rating, CVE/CWE, fingerprint, SLA, RBAC, validation without echo) | 99 passed |
| Web unit (incl. `modulesCopy` and `secopsCopy` uz/en parity) | 23 passed |
| Browser (previous 20 + `secops-browser.mjs` 3: incident flow with playbook, vulnerability entry, viewer read-only, 10 roadmap pages and 4 new pages at 375 px) | 23 passed |
| `secops-smoke.mjs` (incident lifecycle, playbook, assignee isolation, MITRE coverage, vulnerability dedup/SLA/acceptance, cross-org 404, activity log) | Pass, 3 consecutive runs on the same database |
| Inventory, monitoring, collector, knowledge, security (all OpenAPI routes, incl. the new ones), logs, scope smoke | Pass |

## Syslog increment (2026-12-06, fresh `sentinel-qa` stack)

| Suite | Result |
|---|---|
| API unit (incl. `test_syslog.py` 22: RFC 5424/3164/raw parsing, control and bidi characters, size bound, device-time sanity, RFC 6587 framing, source matching incl. IPv4-mapped IPv6, network rules, token bucket, RBAC, query bounds, LIKE escaping) | 121 passed |
| Web unit (incl. `syslogCopy` uz/en parity) | 24 passed |
| Browser (previous 23 + syslog page: invalid network, register, disable, remove, viewer read-only; `/syslog` at 375 px) | 24 passed |
| `syslog-smoke.mjs` (real UDP and TCP: unregistered sender dropped, cross-org overlap refused, parsing, arrival order, filters, rate-limit counter, disable, audit, cross-org isolation) | Pass, 4 consecutive runs on the same database |
| All earlier smoke suites (inventory, monitoring, collector, knowledge, security, logs, scope, secops) | Pass |
| Stress and failure tests on the isolated QA stack (floods, malformed TCP, 300 connections, PostgreSQL stopped 15 s) | See `SYSLOG.md`; no message loss during the database outage |

`scope-smoke.mjs` now waits out the login rate limit (`Retry-After`) like the other suites; the limit itself is unchanged.

## Layout increment (2026-12-06, fresh `sentinel-qa` stack)

| Suite | Result |
|---|---|
| Web lint, typecheck, unit, build | Clean, 24 passed |
| Browser (all four files; updated for the account menu, folded create panels and Syslog tabs) | 24 passed |
| All smoke suites incl. `syslog-smoke.mjs` | Pass |
| Visual audit, 14 pages at 1440 px and 390 px | Single-row top bar, no horizontal page scroll |
