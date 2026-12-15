---
name: sentinel-workflow
description: How to build a Sentinel AI change end to end and which ECC agent or skill to call at each stage (plan, tests, API, SQL, web, security, verification). Use at the start of any feature, bug fix or refactor in this repository.
---

# Sentinel AI build workflow

The agents in `.claude/agents/` and the skills next to this one come from ECC
(github.com/affaan-m/ECC, MIT, see `.claude/ECC-LICENSE`). They are generic. When
their advice conflicts with this repository, **this file and AGENTS.md win**.

## Project facts that override generic ECC advice

- API: FastAPI with **synchronous psycopg** and hand-written SQL, no ORM, no SQLAlchemy.
  Migrations are numbered files in `apps/api/sentinel_api/migrations/NNN_name.sql`.
- Python tests use **unittest**, not pytest: `python -m unittest discover -s tests -v`
  (run in `apps/api` and in `services/ai-gateway`). No coverage tool is configured.
- Python lint/format: `ruff check apps/api services/ai-gateway` and
  `ruff format --check apps/api services/ai-gateway`.
- Web: Next.js + React + TypeScript in `apps/web`. Checks: `npm run lint`,
  `npm run test:unit`, `npm run build`, and `npm run typecheck` where the branch defines it. Smoke and browser tests
  are `node --test` scripts in `apps/web/scripts/` and need the Docker Compose stack.
- Storage: PostgreSQL and Redis via `infra/docker/compose.yaml`. No Supabase, so ignore
  `auth.uid()` RLS advice; tenant isolation is enforced in the API by `org_id`.
- Ids are UUIDs (for example `org_id UUID`); keep that instead of ECC's `bigint` advice.
- Auth: login (and password change, where it exists) uses a Redis rate limiter (30/min per instance,
  10/min per account). Smoke tests must wait out `Retry-After`, never loosen limits.
- Rules from AGENTS.md: feature branch, draft PR, never merge to main without the owner,
  no secrets, no real customer data, no scanning without approved scope, no billable AI
  calls, no fabricated test results. Explain progress to the owner in Uzbek Latin.

## Stage → what to use

| Stage | Use | Notes |
|---|---|---|
| 1. Understand | read `docs/MASTER_PLAN.md`, `docs/ROADMAP.md`, related `docs/*.md` | Pick the smallest vertical slice. |
| 2. Tests first | `tdd-guide` agent | Write unittest / node:test cases that fail first. Replace its `npm test` and coverage steps with the commands above. |
| 3. SQL and migrations | `database-reviewer` agent, `postgres-patterns` skill | New numbered migration; UUID ids as elsewhere, `timestamptz`, FK indexes, parameterised queries only. |
| 4. API code | `fastapi-reviewer` + `python-reviewer` agents | Run after writing Python; they report findings, you fix them. |
| 5. Web code | `typescript-reviewer` + `react-reviewer` agents | Run both on any `.tsx` change; only `typescript-reviewer` on plain `.ts`/`.mjs`. |
| 6. Error paths | `silent-failure-hunter` agent | Swallowed exceptions, `except: pass`, fallbacks that hide outages. |
| 7. Security | `security-reviewer` agent, `security-review` skill | Always for auth, tenant isolation, input handling, collectors, syslog, AI gateway. Skip the Solana and payments parts of the skill. |
| 8. Verify | `verification-loop` skill | Use the real commands from "Project facts" in each phase; report PASS/FAIL honestly, mark Compose smoke tests NOT PERFORMED if Docker is unavailable. |
| 9. Ship | draft PR | Record assumptions, risks, open questions and acceptance criteria in the PR description. |

Run reviewer agents in parallel when their scopes do not overlap (for example
`fastapi-reviewer` and `react-reviewer` on a full-stack change). Fix CRITICAL and HIGH
findings before opening the PR; list MEDIUM ones in the PR description.

## Not installed on purpose

ECC also ships 28 hooks, about 320 other skills and 60 other agents. They were left out
because the hooks run on every tool call and most skills target other stacks. Add a
specific piece only when a task needs it, after reading it.
