# QA and security audit: Stage 1 (2026-12-05/06)

Branch `qa/full-platform-audit`, stacked on `feat/ai-knowledge-rag` (PR #11), which is stacked on
`feature/enterprise-ui-v2`. Scope: section 36 of the Master QA prompt, "first immediate task". Every
result below comes from a command that was actually run. Nothing was tested against real network
devices, and no real customer data was used.

## 1. Environment used

- WSL2 Ubuntu, Docker Desktop, CPU only.
- An isolated Compose project `sentinel-qa` with its own volumes, a generated password in a scratch env
  file, and ports 18001/13001. The owner's `.env`, database and volumes were not touched.
- Synthetic accounts: `smoke-user` (admin, lab-one), `smoke-user-other` (admin, lab-two),
  `smoke-viewer` (viewer, lab-one), `smoke-nomember` (no organization).
- `AI_PROVIDER=mock`. The live Ollama run (qwen3:4b, bge-m3) is documented in `AI_KNOWLEDGE.md`;
  it was not repeated in this stage.

## 2. Repository and PR inventory

| PR | Branch → base | State | Notes |
|---|---|---|---|
| #1 | `codex/initial-sentinel-ai` → main | open | Old scaffold, superseded by #2–#9. Recommend the owner closes it |
| #2–#9 | various → main | merged | Sprints 1–4, collector mock, UI foundations |
| #10 | `feat/github-workflow-safe-updates` → main | open draft (Codex) | Docs set, `scripts/update-local.sh`, lockfile advisory fix. **Not modified by this branch** |
| #11 | `feat/ai-knowledge-rag` → `feature/enterprise-ui-v2` | open draft | AI Gateway, Knowledge Center, RAG |
| this | `qa/full-platform-audit` → `feat/ai-knowledge-rag` | draft | This audit |

To avoid conflicts with PR #10, this branch does not create or edit `SECURITY.md`, `DEPLOYMENT.md`,
`PROGRESS.md`, `ROADMAP.md`, `AI_INTEGRATION.md`, `CHANGELOG.md` or `MASTER_PLAN.md`. New audit material
lives in `QA_AUDIT.md`, `BUG_TRACKER.md`, `TEST_MATRIX.md` and `KNOWN_LIMITATIONS.md`.

## 3. Capability and defect matrix

States follow the prompt: Implemented and verified · Implemented but unverified · Partially implemented ·
Simulated · Broken · Planned · Blocked. "Verified" means an automated test ran in this stage.

| Area | Capability | State | Evidence |
|---|---|---|---|
| Identity | Login, scrypt hashes, Redis sessions, HttpOnly cookie, logout revocation | Implemented and verified | `test_auth*`, `smoke.mjs`, `security-smoke` "logout revokes" |
| Identity | Per-account and per-instance login rate limit | Implemented and verified | unit tests; CI needs `sleep 61` because of it |
| Identity | Organization membership, admin/viewer RBAC | Implemented and verified | `security-smoke`: 13 admin-only routes return 403 to viewer; no-membership account gets 403 |
| Identity | Every non-public route requires a valid session | Implemented and verified | `security-smoke` probes every OpenAPI route × 3 bad tokens → 401 |
| Identity | MFA, SSO, password reset, account lockout UI | Planned | — |
| Tenancy | Cross-organization isolation (assets, history, documents, search, audit) | Implemented and verified | `security-smoke` IDOR test, `knowledge-smoke` |
| Tenancy | PostgreSQL row-level security | Planned | Isolation relies on application queries |
| Inventory | Asset CRUD, search, filters, history | Implemented and verified | `inventory-smoke` |
| Inventory | Audit trail of manual changes | Implemented and verified (new) | `/inventory/audit`, UI panel, `security-smoke` |
| Inventory | Discovery | Simulated | RFC 5737 allowlist; 6 escape attempts refused |
| Onboarding | Real device onboarding (SNMP/SSH/API, credentials vault) | Planned | No real device can be added beyond a name/IP record |
| Monitoring | Scheduler, alerts, dedup, acknowledge, events | Simulated (verified) | `monitoring-smoke`; results come from fixtures |
| Monitoring | Worker survives DB outage, restarts, stops cleanly | Implemented and verified (new) | fault tests §5, `WorkerResilienceTests`, `WorkerShutdownTests` |
| Collector | ICMP/SNMPv3 policy, mock checks | Simulated (verified) | `collector-smoke`; no packets leave the host |
| Collector | Real ICMP/SNMP, enrollment, revocation | Planned | — |
| AI | Gateway, mock and Ollama adapters, queue, timeouts | Implemented and verified (unit + manual live run) | 13 gateway tests; live run in `AI_KNOWLEDGE.md` |
| AI | Model Manager, per-org model selection, usage metering | Implemented and verified | `knowledge-browser`, `knowledge-smoke` |
| AI | Knowledge upload, sandboxed parsing, hybrid retrieval, RAG with citations | Implemented and verified (mock provider) | `knowledge-smoke`, `test_rag`, `test_knowledge` |
| AI | Recovery of documents stuck in `processing` after a restart | Implemented but unverified end to end (new) | Reindex picks them up after 10 min; no automated restart test yet |
| AI | External providers, agents, AI Shield, continuous learning | Planned | `ARCHITECTURE_V4.md` |
| UI | Shell, modes, themes, palette, uz/en, report | Implemented and verified | `browser.mjs`, `experience.mjs`, i18n test |
| UI | Stored-XSS resistance | Implemented and verified | `security-smoke` renders `<img onerror>` asset name escaped |
| Web hardening | CSP, frame denial, nosniff, referrer and permissions policy | Implemented and verified (new) | `security-smoke` headers test |
| API hardening | nosniff, frame denial, strict CSP, no CORS | Implemented and verified (new) | `SecurityHeaderTests`, `security-smoke` |
| Ops | Restart policy, health checks for all long-running services | Implemented and verified (new) | Compose; collector heartbeat health check |
| Ops | Backups, restore drill, TLS termination, log shipping | Planned | `scripts/update-local.sh` in PR #10 requires a verified backup id, but no backup tool exists yet |
| Pentest, SIEM, DevSecOps, integrations (FortiGate, Cisco, …) | — | Planned | None is presented as working |

## 4. Security review results

| # | Check | Method | Result |
|---|---|---|---|
| S1 | Authentication on every route | OpenAPI-driven probe, 3 token variants | Pass |
| S2 | Vertical privilege escalation | Viewer on 13 admin endpoints + upload | Pass (403) |
| S3 | IDOR / cross-tenant | Other org reads, edits, deletes, searches by id | Pass (404, no leakage) |
| S4 | SQL injection | Code review: all SQL parameterized; the 5 f-strings only interpolate constant column lists. Probes with quotes, `%`, `_`, `\`, tsquery operators | Pass |
| S5 | Stored XSS | Asset name `<img src=x onerror=…>` rendered by the server | Pass (escaped); no `dangerouslySetInnerHTML` in the app |
| S6 | Path traversal in upload filename | `../../../etc/passwd.txt` | Pass (stored as `passwd.txt`, original file is never written to disk) |
| S7 | Oversized and malformed bodies | 20 KB JSON, broken JSON | Pass (413, 422); passwords not echoed in 422 |
| S8 | Discovery scope escape | `0.0.0.0/0`, `10/8`, IPv4-mapped IPv6, wider prefix, loopback, newline | Pass (422/429) |
| S9 | Session revocation | Logout, then reuse token | Pass (401) |
| S10 | CSRF | Server actions check `Origin` against `Host` (`requestOrigin`); cookie is `SameSite=Lax`, HttpOnly | Pass by review; unit test `origin.test.mjs` |
| S11 | Clickjacking and MIME sniffing | Response headers | **Failed, fixed** (BUG-001, BUG-002) |
| S12 | CORS | Cross-origin request and preflight | Pass (no `Access-Control-Allow-Origin`) |
| S13 | Secrets in Git | `git ls-files` and history for `.env`, keys | Pass (none) |
| S14 | Python dependencies | `pip-audit -r requirements.txt` | Pass (no known vulnerabilities) |
| S15 | Node dependencies | `npm audit` | 1 critical (`cross-spawn`, dev-only, Windows-only advisory) and 1 low (`minimatch`, dev-only); `--omit=dev`: 0. Already fixed by Codex PR #10's lockfile update; not duplicated here (BUG-007) |
| S16 | SSRF | AI Gateway: `follow_redirects=False`, `trust_env=False`, URL validated at start-up, not user-controlled | Pass by review |
| S17 | Container hardening | Compose review | `cap_drop: ALL`, `no-new-privileges`, non-root images, internal `data` network, no Ollama port. API root filesystem made read-only (BUG-005) |
| S18 | Docker socket exposure | Compose review | Not mounted anywhere |

## 5. Fault-injection results (isolated stack only)

| Fault | Before this branch | After |
|---|---|---|
| PostgreSQL stopped | API `/health/ready`, `/assets`, `/auth/me` → 503; web pages render; collector logs `OperationalError` **every second** | Same 503s; collector backs off 2, 4, 8 … 30 s |
| PostgreSQL restarted | API and collector recover without restart | Same |
| Redis stopped | `/health/ready` and login → 503; sign-in page renders | Same; recovers after restart |
| Collector killed (`docker kill`) | Stays `Exited (137)`; monitoring silently stops | `restart: unless-stopped`, heartbeat health check marks a stuck worker `unhealthy` |
| `docker stop collector` | Took the full 10 s timeout, then SIGKILL (PID 1 ignored SIGTERM) | Stops in under 1 s and logs "worker stopped" |
| Unexpected exception in a worker iteration | Would end the loop (only `psycopg.Error` was caught) | Logged; loop continues with backoff |

## 6. What was not done in Stage 1

- Real device onboarding and real monitoring: they do not exist yet, so they cannot be "verified".
  They are listed as Planned, not as passing.
- Load and performance tests, backup/restore drills, TLS, and container image CVE scanning (Trivy is
  not installed locally). These are in `BUG_TRACKER.md` as open items for later stages.
- A repeat of the live Ollama run.
