# Zone environments and operator consoles

Entering a zone changes the whole shell, not only the page:

| Zone | Environment | Console |
|---|---|---|
| Red Team (`/red` and its sections) | Offensive operations: near-black with blood red and terminal green, monospace type, CRT scanlines, `root@nazar:~/red#` in the breadcrumbs, `$` section titles, a blinking cursor on the open section. | **Operator console** on `/red`: `status`, `scope`, `check <ip\|cidr\|host>`, `targets [n]`, `recon <ip\|name>`, `findings [n]`, `engagements`, `ttp`, `cve`, `goto`. |
| Blue Team (`/blue` and its sections) | Security operations centre: navy grid, cyan HUD corner brackets on panels, a radar sweep along the top bar, `SOC ▸` in the breadcrumbs. | **SOC console** on `/blue` with a THREATCON gauge (5 calm … 1 critical incident open): `status`, `incidents [n]`, `attackers`, `hunt <text> [--hours N]`, `intel <ip>`, `geo`, `ttp`, `cve`, `goto`. |

The first visit to a zone in a browser session plays a two-second entry sequence typed from real figures
(active scopes and targets; THREATCON and active incidents). Any key or click skips it.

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

- The light theme keeps its look (chosen for readability); every other theme takes the zone environment.
- "Reduce motion" turns off the entry sequence and every animation.
- Works on a 375 px screen; the console can go full screen.

Code: `apps/web/app/ops-console.ts` (commands, validation, formatters, copy), `ops-console-actions.ts` (server
action), `ops-console-view.tsx` (console and entry sequence), `zones-env.css`. Tests: `scripts/ops-console.test.mjs`,
`scripts/secops-browser.mjs`.
