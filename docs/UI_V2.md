# Enterprise UI v2 — implementation report

## Repository audit (before changes)
- Next.js 16 (App Router, standalone), React 19, TypeScript strict, ESLint, Playwright-core; no UI library, no charts, CSS in one `globals.css`.
- Server-side session: backend bearer token in an httpOnly `sentinel_session` cookie; pages call the API from server components (`session.ts`).
- API (FastAPI): `/auth/*`, `/assets`, `/topology`, `/monitoring`, `/monitoring/alerts`, `/collector`, `/inventory/access`, `/discovery`; org-scoped RBAC (admin/viewer); all data synthetic/mock. No preferences, org-name, metrics, security or AI endpoints.
- i18n: three ad-hoc dictionaries (uz/en). CI: API lint/tests, web lint/unit/build, compose + smoke + browser tests.
- Unchanged: backend, migrations, compose, auth/cookie handling.

## What was built (Phase A + B)
Foundation: tokens + 8 themes, shell, command palette, 3 modes, mode-specific navigation, shared widgets/charts, data-state model. Dashboards: Easy / Professional / Expert on real API data with explicit Synthetic/Planned/Not-collected labelling; signed-out demo preview kept and labelled. Extras: `/api/search` (session-proxied, debounced, cancellable), `/api/report` (Markdown export), notification centre, Copilot status panel, controlled auto-refresh.

## Design decisions
- Mode/theme in non-secret cookies written synchronously by the client and strictly parsed (enum, safe fallback) by the server; theme applied pre-hydration from the cookie (no flash). Per-account persistence needs a backend endpoint (roadmap R1.1).
- No fabricated metrics: Security posture, EPS, incidents, vulnerabilities, MTTD, MITRE, risk, auth events, throughput, CPU/RAM, services, AI findings render as "Planned"/"Not collected". MTTA/MTTR are computed from real alert timestamps (synthetic data, labelled).
- Alerts have no severity in the API, so charts show alert *states*, not severities.
- Inert planned modules in the sidebar are non-focusable and badged; there are no placeholder buttons.
- Org selector omitted: the API exposes no organization name/list (single membership). Role chip shown instead.
- No new runtime dependencies; charts are SVG.

## Known limitations
Per-browser (not per-account) preferences; dashboards limited to first 100 assets (flagged "partial"); no table virtualisation yet; topology/inventory/monitoring pages keep their pre-redesign layouts (re-skinned only); Russian not translated; no axe audit yet; geographic maps, dashboard builder, fullscreen widgets not started.

## Run locally
`cp .env.example .env` (set `POSTGRES_PASSWORD`), `docker compose --env-file .env -f infra/docker/compose.yaml up --build`, open http://localhost:3000. Create an account: `docker compose … exec api python -m sentinel_api.accounts create-user NAME --password-stdin` then `assign-membership lab-one NAME admin`.
Web checks (Node 24): `cd apps/web && npm ci && npm run lint && npm run typecheck && npm run test:unit && npm run build`. Browser/smoke tests need the stack and `SMOKE_PASSWORD` (see CI workflow).

## Screenshots
`docs/screenshots/` (captured by `scripts/experience.mjs` from the running app): `mode-easy|professional|expert.png`, `mobile-*.png`, `theme-*.png` (8), `copilot.png`, `command-palette.png`, `wall-display-command-center.png`.
