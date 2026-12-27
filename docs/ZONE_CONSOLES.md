# Zone environments and operator consoles

Entering a zone marks the shell with one thin colour cue — a line under the top bar, the active sidebar marker
and the bar beside each page title — and keeps the chosen theme's palette and typography. Until 2026-12-17 the
zones restyled the whole shell (monospace text, scanlines, glow, HUD corners, a full-screen entry sequence);
that was removed because it tired the eyes over a working day. Red is reserved for severity, so the Red Team
cue is a muted rose (`#e0707e`), not the critical red.

| Zone | Cue | Console |
|---|---|---|
| Red Team (`/red` and its sections) | Muted rose. | **Operator console** on `/red`: `status`, `scope`, `check <ip\|cidr\|host>`, `targets [n]`, `recon <ip\|name>`, `findings [n]`, `engagements`, `ttp`, `cve`, `goto`. |
| Blue Team (`/blue` and its sections) | Calm blue (`#5b9cf0`). | **SOC console** on `/blue` with a THREATCON gauge (5 calm … 1 critical incident open): `status`, `incidents [n]`, `attackers`, `hunt <text> [--hours N]`, `intel <ip>`, `geo`, `ttp`, `cve`, `goto`. |

## Easy to use

- **One click:** buttons under the console run the common commands (Overview, Targets, Incidents, Attackers…).
- **Small forms:** "Check an address", "Look up an asset", "Search the logs", "Check an IP", "Look up a CVE".
- **Typing:** Tab completes, ↑ ↓ walk the history, Ctrl+L clears, `help <command>` explains one command.
- **Every answer ends with a plain next step** ("→ …"): what the result means for you and where to go.
- uz / ru / en.

## Safety

- The consoles only **read**. No command starts a scan, a test, a block or any change; those stay on their pages
  (Pentest Center, Web checks, firewall proposals) behind their own approvals.
- Commands come from a fixed list per zone; arguments are validated (IP, CIDR, host, ATT&CK id, CVE id, hours,
  counts) before any request. `goto` opens only fixed in-app sections. Unknown commands are refused.
- Every request runs on the server with the person's own session, so the API applies roles and tenant scoping.
  Red Team `check` and `recon` use the Scope Manager's decision and are recorded in its log like any check.
- Output is plain text; nothing from logs or devices is rendered as HTML.

## Look and access

- Every theme keeps its own palette inside zones; only the zone cue colour changes.
- "Reduce motion" turns off every console animation.
- Works on a 375 px screen; the console can go full screen.

Code: `apps/web/app/ops-console.ts` (commands, validation, formatters, copy), `ops-console-actions.ts` (server
action), `ops-console-view.tsx` (console), `zones-env.css`. Tests: `scripts/ops-console.test.mjs`,
`scripts/secops-browser.mjs`.
