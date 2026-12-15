# Bug tracker

Priorities: **P0** data loss, security breach or platform down · **P1** security weakness or broken core
flow · **P2** degraded behaviour with a workaround · **P3** minor · **P4** cosmetic or documentation.

| ID | Pri | Title | Found by | Status | Fix and regression test |
|---|---|---|---|---|---|
| BUG-001 | P1 | Web app sent no CSP, `X-Frame-Options` or `nosniff`; admin pages could be framed (clickjacking) | `security-smoke` | Fixed | `next.config.ts` headers; `security-smoke` "web responses carry browser security headers" |
| BUG-002 | P2 | API responses lacked `nosniff`, frame denial and CSP | `security-smoke` | Fixed | `main.py` middleware; `SecurityHeaderTests` |
| BUG-003 | P1 | Collector container had no restart policy; after a crash, synthetic monitoring stopped silently | Fault test | Fixed | `restart: unless-stopped` on all services; heartbeat health check |
| BUG-004 | P2 | Worker retried every second during a DB outage (log flood) and stopped on any non-psycopg exception | Fault test | Fixed | Exponential backoff, broad catch with logging; `WorkerResilienceTests` |
| BUG-005 | P3 | API container root filesystem was writable | Compose review | Fixed | `read_only: true` and a 64 MB `/tmp` tmpfs |
| BUG-006 | P2 | Collector ignored SIGTERM as PID 1; `docker stop` killed it mid-transaction after 10 s | Fault test | Fixed | Signal handlers; `WorkerShutdownTests` |
| BUG-007 | P3 | `npm audit`: `cross-spawn` (critical, Windows-only, dev tool) and `minimatch` (low, dev) | `npm audit` | Fixed in PR #10 (Codex) | Lockfile update lives in PR #10; not duplicated |
| BUG-008 | P2 | Manual inventory changes (create, edit, delete) left no audit record | Code review | Fixed | `006_asset_audit.sql`, `/inventory/audit`, UI panel; `security-smoke` IDOR test checks the trail |
| BUG-009 | P2 | Documents could stay in `processing` forever if the API restarted during indexing | Code review | Fixed (unit only) | `/knowledge/reindex` now also picks up documents stuck for 10 min |
| BUG-010 | P2 | A database error while loading membership surfaced as 500 instead of 503 | Fault test review | Fixed | `inventory.membership` maps `psycopg.Error` to 503 |
| BUG-011 | P3 | CSP needs `'unsafe-inline'` for scripts because Next.js inlines RSC payloads | Header work | Open | Move to nonce-based CSP via middleware (Stage 3) |
| BUG-012 | P2 | No PostgreSQL row-level security; isolation relies on every query filtering `org_id` | Review | Open | Stage 3 |
| BUG-013 | P2 | No backup or restore tooling, although PR #10's updater asks for a verified backup id | Review | Open | Stage 6 (recovery) |
| BUG-014 | P3 | PR #1 (old scaffold) is still open and could be merged by mistake | Repo inventory | Open | Owner decision: close it |
| BUG-015 | P3 | CI `push` trigger covers only `main` and `feat/**`; `qa/**` branches run only on pull requests | Repo inventory | Open | Owner decision |
| BUG-016 | P3 | At 320 px, the knowledge and AI pages scrolled sideways: visually hidden table headers escaped the table scroller | Overflow scan | Fixed | `.table-wrap { position: relative }`; browser overflow tests |
| BUG-017 | P3 | At 320 px in Uzbek, long button labels and the account block widened the page | Browser test | Fixed | Buttons wrap on narrow screens |
| BUG-018 | P4 | Expert "Recent authentication events" widget said the API exposes no such events | Review | Fixed | Widget now reads sign-in events from the activity log |
