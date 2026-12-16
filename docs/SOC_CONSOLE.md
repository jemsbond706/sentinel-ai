# SOC console (`/soc`)

A live Security Operations Centre workspace that unifies **SIEM** (detection) and
**SOAR** (automated response) on one screen, in the **Blue Team** zone ("SOC konsoli").
It replaces the previous experience where SIEM was a small card among many: here the
live event stream is the centre of a real analyst console.

## Layout

- **Threat-level banner** — one number (1 worst … 5 calm) from real counts
  (`threatLevel()` in `ops-console.ts`), plus SIEM analyzer status and the posture score.
- **KPI strip** — attacks, critical, attack sources, open problems, active automation
  rules, responses in 24h.
- **Three columns:**
  1. **Live event stream** — the most recent SIEM events, severity-coloured, newest first
     (the "tail"). Each row: time (UTC `HH:MM:SS`), severity, event name/category, source.
  2. **Correlation** — top attack sources (with country and count), top attack types, and
     an over-time bar of attacks.
  3. **Automated response (SOAR)** — active rules with their `trigger → actions` and fire
     counts, recent automation runs (with status and linked incident), and the waiting
     queues (block proposals, untriaged incidents, AI threats, …).

## Live refresh

`SocLive` (`soc-live.tsx`, client) calls `router.refresh()` on a 10-second interval,
which re-runs the page's server-side fetch so every figure updates in place. A **pause**
toggle stops it; a **window** selector (1h / 6h / 24h / 3d) re-queries. A pulsing dot and
a last-updated clock show it is live. All motion is suppressed under
`prefers-reduced-motion`.

## Data

No new API. The page fetches, in parallel:

| Endpoint | Gives |
|---|---|
| `GET /siem/summary?hours=` | counts, attackers, attack types, timeline, open problems, analyzer |
| `GET /siem/events?hours=&limit=40` | the live event stream |
| `GET /automation` | SOAR rules, recent runs, waiting queues, stats |
| `GET /dashboard/security` | posture score |

## Files

- `app/[locale]/soc/page.tsx` — fetch + compose.
- `app/soc-console.tsx` — the console presentation (pure).
- `app/soc-live.tsx` — client auto-refresh bar.
- `app/soc-copy.ts` — uz/en/ru copy and time windows.
- Styles: `.soc-*` in `app/globals.css`.
- Nav: `socConsole` entry in `shell/nav.ts`, Blue "detect" group in `zones.ts`.
- Browser test: `scripts/secops-browser.mjs` (the real-data page loop includes `soc`).
