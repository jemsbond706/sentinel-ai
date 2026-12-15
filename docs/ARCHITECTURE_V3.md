# Nazar V3 — modular architecture, integration contract, automation security model

Status: **design document**. Nothing below except the existing monolith, collector mock and UI is implemented; see CAPABILITY_MATRIX.md.

## 1. Principles
Modular monolith (FastAPI) with isolated worker processes; clean module interfaces so a module can later become a service. One identity, organization model, asset inventory, event model, audit log and design system shared by all workspaces. Read-only by default. No GPU required; local AI optional. Fits the 19 GB WSL2 dev box: Postgres + Redis + API + 1–2 workers + web ≈ 2–3 GB.

## 2. Modules (all inside `apps/api/sentinel_api/<module>/`, each exposing a `service.py` interface and owning its tables)
| Module | Responsibility | Runs in |
|---|---|---|
| inventory (CMDB) | assets, relationships, sites, VLAN/IPAM, ownership | API |
| integrations | contract registry, configuration, secret references, health | API + worker |
| collectors | enrollment, revocation, job leasing, result intake | API + collector agents |
| monitoring | schedules, checks, metric storage, alert rules | worker |
| events | normalised event envelope, ingestion, provenance | worker |
| correlation | rules over events/alerts, incident creation | worker |
| vulnerability | findings, dedup, lifecycle, SLA | worker |
| workflows | definitions, versions, executions, node runtime | worker |
| policy | permissions + approval decisions, independent of AI | API (in-process library) |
| ai | gateway, orchestrator, agents, typed tools | worker + `services/ai-gateway` |
| notifications | channels, templates, rate limits | worker |
| reporting | templates, rendering, schedules | worker |
| credentials | encrypted secret store (envelope encryption, per-org keys) | API |
| audit | append-only audit and compliance export | API |

Workers pull from Postgres-backed queues (`SELECT … FOR UPDATE SKIP LOCKED`) first; Redis is used for sessions/rate limits. Introduce a broker only when measured load requires it.

## 3. Workspaces
Network Ops, System Ops, Cyber Defense/SOC, Authorized Pentest, DevSecOps, Automation Studio. A workspace is a **navigation + dashboard + permission bundle** over the shared modules (not a separate app). Users pick a preferred workspace at onboarding; experience mode (Easy/Professional/Expert) is orthogonal; **plan entitlements** (Community/Professional/Business/Enterprise) are a third, separate axis checked by the backend.

## 4. Integration contract
```
Integration {
  id, version, vendor, category,                 # e.g. "fortinet.fortigate", "network.firewall"
  capabilities: [monitor|inventory|config_backup|logs|actions…],
  config_schema (JSON Schema), secret_refs: [name],   # secrets never inline
  compatibility: { product_versions, api_versions },
  permissions: [read:assets, write:events…],      # least privilege requested
  rate_limits: { per_minute, concurrency },
  test_connection(config, secrets) -> Result,
  collect(scope, since) -> Iterator[Observation],  # observations carry evidence + provenance
  health() -> up|degraded|down + last_error (sanitised)
}
```
Observations are the only data an integration may produce: `{asset_ref, kind, value, observed_at, source, evidence_ref, confidence}`. A relationship (topology edge) must carry `evidence = lldp|cdp|api|manual|inferred`; the UI shows only verified evidence as "discovered". Agent-based and agentless integrations implement the same contract; agents connect **outbound** over mTLS with a short-lived enrollment token, rotate keys, and are revocable (revocation list checked on every lease).

## 5. Event model and provenance
Raw payloads are stored immutably (hash + source + received_at) beside the normalised event; normalisation is versioned and reproducible. Simulated sources set `origin=simulated`, which every API response and UI panel propagates — simulated data can never be promoted to a real incident.

## 6. Automation levels
| Level | Name | Allowed | Default |
|---|---|---|---|
| L1 | Observe | read-only collection and display | ✔ |
| L2 | Recommend | evidence-based suggestions (no execution) | |
| L3 | Assisted | execute after explicit human approval | |
| L4 | Autonomous | execute pre-approved, low-risk, reversible actions within limits | |
Level is configured per organization × action type × asset group; the **policy engine** decides, never the model. A model can only *propose* a typed action; the engine evaluates `(actor, org, action, target, risk, level, schedule window, rate budget)` and returns allow / needs_approval / deny, recorded in the audit log.

## 7. Workflow engine security model
- Definitions are versioned, immutable once published; executions pin a version. Each execution has an id, trigger evidence, per-node input/output hashes and a full trace in audit.
- Nodes: triggers (event, schedule, metric), conditions, API request (allow-listed hosts, timeout, size cap), transform (sandboxed, no code eval), AI analysis (read-only), policy check, human approval, action, verification, notification, error handler, rollback, report.
- Controls: dry-run default for new workflows; idempotency keys per (workflow, trigger, target, window); retries with backoff and caps; per-node/execution timeouts; concurrency limit per workflow and org; cancellation; **loop prevention** (max depth, max node executions per run, trigger cool-down, cycle detection at publish time, causality chain id so an action's own events cannot re-trigger the same workflow); rollback only where an action declares an inverse; verification node required after every L3/L4 action.
- Credentials are injected by reference at execution time inside the worker, never exposed to the workflow definition, AI, or logs.

## 8. AI orchestration
One orchestrator with a router (local Ollama / external / hybrid) and specialised **agent profiles** (Network, System, SOC Analyst, Pentest Assessment, DevSecOps, Database, Incident Response, Threat Intelligence, Automation, Report) = prompt + allowed tools + output schema; not separate models. Rules:
1. Tools are typed functions with JSON-schema arguments, scoped by the caller's RBAC and organization; there is no shell, raw network or credential tool.
2. Logs, documents, web pages and tool results are **untrusted data**: wrapped as data, never concatenated into instructions; instruction-like content is flagged; tool calls requested by retrieved content are ignored.
3. Cross-organization isolation: retrieval and tool queries are filtered by `org_id` server-side; the orchestrator holds no cross-org context; per-org caches.
4. External providers receive only redacted, minimised context and only when the org policy opts in; default is local/none.
5. Outputs are structured: `{observations[], hypotheses[], recommendations[], evidence_refs[], uncertainty}`; the UI labels each class. Every call is audited (prompt hash, tools used, provider, tokens).

## 9. Authorized assessment workspace
Assessment requires: an **authorization record** (owner, scope as explicit hosts/CIDRs/URLs, window, signer, evidence file), ownership verification (DNS TXT / file token / admin attestation), a target allow-list derived from it, rate limits and quotas, per-tool timeouts, isolated worker with no access to platform secrets, full audit. Adapters (Nmap, OWASP ZAP, Greenbone, Nuclei, testssl.sh) are invoked as external processes with fixed, validated argument templates — never free-form command lines. Findings are deduplicated by fingerprint, keep raw tool output as evidence, support remediation tracking and retest. No exploitation automation, no scanning outside the allow-list, no public-internet sweep.

## 10. Deployment profiles
Local (compose), self-hosted (compose/packages), SaaS (control plane + customer collectors), hybrid (collectors in customer network, outbound-only), isolated enterprise (no external AI, offline updates). Same artifacts; differences are configuration and entitlements.

## 11. Entitlements (separate from modes)
`entitlements(org) -> {assets_max, workflows_max, ai_tokens, integrations[], retention_days, features[]}` enforced in backend services. Community: useful free monitoring (core inventory, ICMP/SNMP, alerts, dashboards). Professional/Business: more assets, automation L2/L3, reporting, AI quotas, integrations. Enterprise: private deployment, SSO, advanced org controls, L4. Licence checks stay out of the monitoring core path (MASTER_PLAN requirement).
