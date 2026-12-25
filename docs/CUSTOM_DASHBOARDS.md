# Dashboard studio (custom dashboards)

A Kibana-style builder that lets a person compose their own dashboard from a fixed
catalog of widgets and save it. Reachable at **`/{locale}/dashboards`** ("Maxsus
panellar" / "Custom dashboards") in the **System** zone.

Members can view saved dashboards and live widgets. The page renders editing controls only for a
confirmed organization admin. If role lookup fails, the editor stays hidden. An unavailable dashboard
list is distinct from an empty list. API permissions remain authoritative.

## What an administrator can do

1. **Create** a dashboard by name on the list page.
2. **Add** widgets from the catalog (one click each).
3. For each widget: choose its **visualisation** (where more than one is allowed),
   cycle its **size** (`sm` → `md` → `lg`), **move** it up/down, or **remove** it.
4. **Rename** and **Save** the dashboard; **Delete** it.
5. Reopen any saved dashboard from the list; widgets always redraw with live data.

Charts animate on render (bars grow from the baseline, donut/gauge/line marks draw
in, cards rise), and all animation is suppressed under `prefers-reduced-motion`.

## Widget catalog

The catalog is defined once, server-side, in `apps/api/sentinel_api/custom_dashboards.py`
(`WIDGETS`) and mirrored in the web copy (`apps/web/app/dashboard-studio-copy.ts`).

| Widget | Visualisations | Source |
|---|---|---|
| `events_timeline` | bars, line | security events per hour, last 24h |
| `posture` | gauge | security posture score / band |
| `open_incidents` | stat | open incidents (+ critical count) |
| `attackers` | stat | distinct attack sources, last 24h |
| `log_sources` | stat | active log sources |
| `attacks_severity` | donut, bars | blocked/observed attacks by severity, 24h |
| `vulns_severity` | bars, donut | open vulnerabilities by severity |
| `automation_rules` | stat | enabled automation (SOAR) rules |
| `active_playbooks` | stat | response playbooks started on incidents |
| `risk_assets` | table | top risky assets (critical/high, KEV flag) |

All figures are read with the existing dashboard query (`dashboard_security`) plus a
couple of small aggregates; the studio adds no new data collection. Visualisations
reuse the dependency-free SVG charts in `apps/web/app/viz/Charts.tsx`.

## API

Base path `/custom-dashboards` (`apps/api/sentinel_api/custom_dashboards.py`):

| Method & path | Role | Purpose |
|---|---|---|
| `GET /catalog` | Member | widget keys + allowed viz + defaults |
| `GET /metrics` | Member | one live figures bundle for every widget |
| `GET ""` | Member | list the org's dashboards |
| `GET /{id}` | Member | one dashboard |
| `POST ""` | Admin | create (201); caps at 40 per org |
| `PUT /{id}` | Admin | replace name + layout |
| `DELETE /{id}` | Admin | delete (204) |

### Layout format & validation

A layout is a JSON array (max 24 widgets) of
`{ "id", "widget", "viz", "size" }`. `_validate()` rejects an unknown widget, a viz
the widget does not allow, a bad size, or duplicate ids with `422`. Only the layout
is stored (table `custom_dashboards`, migration `035_custom_dashboards.sql`); figures
are never persisted. Dashboards are scoped to the organization and cascade-deleted
with it.

## Files

- API: `migrations/035_custom_dashboards.sql`, `custom_dashboards.py`, `main.py` (router),
  `tests/test_custom_dashboards.py`.
- Web: `dashboard-studio-copy.ts` (catalog titles + uz/en/ru), `widget-view.tsx`
  (widget → chart), `dashboard-studio.tsx` (client editor), `dashboard-studio-actions.ts`
  (server actions), `[locale]/dashboards/page.tsx` (list + editor), studio styles and
  chart animations in `globals.css`, nav entry in `shell/nav.ts`.
- Browser test: `scripts/experience.mjs` ("dashboard studio: a user builds, …").
