# Nazar design system (UI v2)

Source of truth: `apps/web/app/theme.css` (tokens), `apps/web/app/globals.css` (components), `apps/web/app/viz/` (charts).

## Principles
- Components read **semantic tokens only**; a theme is a set of token values. No component hard-codes a colour.
- Restrained: 6 px radius, 1 px borders, no glow, no decorative animation (the only motion is a loading shimmer, disabled under `prefers-reduced-motion`).
- Every data panel states **what its data is** (Synthetic / Demo / Not collected / Planned are badged; live is unbadged), **where it came from** and **when** (title tooltip).
- Missing capability is shown as an explicit, dashed "Planned" or "Not collected" panel. Numbers are never invented.

## Colour discipline (2026-12-17)
- Colour carries meaning: red/orange/yellow/green are severity and state only. Panel headings use the text
  colour, not the accent or zone colour.
- Buttons: the page's one main action is `.btn.primary` (solid accent). Form submits use `.button`, a tinted
  accent with text-coloured label, so a page with several forms does not glare. Secondary actions use `.btn`.
- Links are underlined with a half-strength underline; feed and timeline entries read as text and show the link
  on hover/focus.
- Zones (Red Team, Blue Team) add one thin colour cue only; see ZONE_CONSOLES.md.
- Read-once text (rules, how-to, limits) goes in `InfoNote` (`info-note.tsx`), folded by default. Banners stay
  only for state a person must see now (errors, synthetic/demo data, missing telemetry).
- Widgets badge only non-live data; source and update time are in the title tooltip.

## Tokens
`--bg --bg-2 --surface --surface-2 --border --border-strong --text --text-2 --accent --accent-2 --accent-contrast --c-critical --c-high --c-medium --c-healthy --c-info --c-muted --focus --shadow --radius --font --mono`

## Themes
`cyber-dark` (default, palette from the product brief) · `cyber-blue` · `cyber-green` · `cyber-purple` · `graphite` · `enterprise-light` · `oled-black` · `command-center` (root font ×1.25, ×1.5 above 1920 px; reset on narrow screens).
`scripts/preferences.test.mjs` verifies every theme exists and meets WCAG AA contrast (4.5:1) for text, secondary text and accent pairs.

## Experience modes vs. security
Modes (`easy | professional | expert`) change layout, density, vocabulary and navigation only. They are stored in the `sentinel_mode` cookie (no secret, no authority). Authorization is decided by the backend from the session token on every request; the shell shows the server-reported role (`Admin`/`Viewer`) so users can see the mode does not change it.

## Adding a theme / language
- Theme: add the id to `themes` in `preferences.ts`, a block to `theme.css`, a label in `ui-copy.ts`. Tests fail until all three exist.
- Language (e.g. Russian): add `"ru"` to `locales` in `messages.ts`; the compiler lists every missing dictionary entry (`ui-copy.ts`, `messages.ts`, `inventory.ts`, `monitoring-copy.ts`); `scripts/i18n.test.mjs` verifies key parity and `{placeholder}` preservation.

## Components
Shell (`shell/`): collapsible searchable sidebar with favourites and recents, mode/theme/language controls, notification centre (real open alerts), Copilot side panel (honest "not connected" state), fullscreen, role chip, platform-readiness indicator, Ctrl/⌘+K command palette (pages, mode/theme actions, debounced + cancellable device search through `/api/search`).
Dashboards (`dashboards/`): `Widget`, `Kpi`, `Unavailable`, `Frame`, `MiniTopology`. Charts (`viz/Charts.tsx`): Sparkline, Donut, Gauge, TimeBars, StatusGrid, Bar — dependency-free SVG with accessible names.

## Data states
`api.ts` returns `ok | unauthorized | forbidden | error | offline`; widgets add `empty | partial | stale`. Loading uses route `loading.tsx` skeletons. Demo data exists only on the signed-out preview and is labelled.

## Layout patterns (2026-12-06)

Every module page follows the same order so people find controls in the same place everywhere:

1. **Header**: title and one-line purpose on the left; the page's primary action on the right
   (`+ New incident`, `+ Record a vulnerability`, `+ Register source`). Viewers see a dashed
   "read-only" note in the same spot instead of the button.
2. **Result message** of the last action (saved / error), announced with `role=status` or `role=alert`.
3. **KPIs** for the page.
4. **Create panel** (`CreatePanel`, a `<details id="new">`): folded by default above the list, so the list
   is never pushed below a long form. It opens by itself when the list is empty, when the header button asks
   for it (`?new=1#new`), or when the last attempt failed so the person can correct it.
5. **List** with filters. Filters (`AutoFilter`) apply as soon as a select or checkbox changes; text fields
   apply on Enter. Without JavaScript the Filter button is shown and works the same way.
6. Pages with two kinds of content use **tabs** (`.tabs`, links with `aria-current="page"`), e.g. Syslog
   Messages / Sources. An organization without sources starts on Sources.

**Top bar**: one row. Search on the left, then a health dot, notifications, AI Copilot, fullscreen and the
**account menu**. The menu button shows the avatar, name, current mode and role. Inside the menu are the
experience mode (Easy / Professional / Expert, with a one-line hint), language, theme and sign-out.
Signed-out visitors have no account menu, so mode and language stay in the bar.

**Assigned experience mode**: an operator issues credentials with a mode, e.g.
`python -m sentinel_api.accounts create-user alice --password-stdin --mode easy`. To change it later, run
`python -m sentinel_api.accounts set-mode alice expert`.

- At sign-in, a browser without its own mode choice opens the assigned mode.
- A person can still switch modes; the choice is kept in that browser.
- Signing out clears the browser's choice, so the next person gets the mode assigned to them.
- The mode is only a display level. Permissions come from the membership role, which the server enforces.

**Tables on phones** (`table.stack-mobile`, max 40rem): each row becomes a card. Each cell shows its column
name from `data-label`, and the severity colour runs down the card's left edge.

## Languages (2026-12-06)
The interface has three locales: `uz` (default), `ru` and `en`. `en` is the schema for every dictionary.
The compiler and `scripts/i18n.test.mjs` reject a locale with a missing or empty key, or with changed
`{placeholders}`. Built-in playbooks carry all three languages in the API.

Long translations must not break layouts:
- Word-valued KPIs use the smaller `kpi-word` face.
- The account chip shows a short mode name; the full name is in its title.
