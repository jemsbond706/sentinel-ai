# Collector agent (real ICMP reachability)

A collector is a small agent inside a customer network that checks whether assigned devices answer one ICMP echo
per interval. It implements the pilot described in COLLECTOR_DESIGN.md for ICMP. SNMPv3 is still simulated
(ROADMAP Release 1, item 3).

## Security model

- **Outbound only.** The agent connects to Nazar over HTTPS. Nazar never connects to it, so no inbound port is opened.
  The agent uses the web origin people already use: `https://<nazar>/api/collector-agent/{enroll,tasks,results}`.
  That web route forwards exactly these three endpoints to the internal API and nothing else.
- **One-time enrollment.** An administrator creates a collector on `/collectors` and gets an enrollment token
  (`nze_…`). The token is shown once, is valid for 24 h and works once. The agent exchanges it for its own secret
  (`nzc_…`) and stores it in `nazar-collector.json` with mode 0600. Nazar stores only SHA-256 hashes of both.
  Unknown, used, expired and revoked tokens all get the same 401.
- **Scope-bound targets.** Only real inventory assets can be assigned, and each asset only to one collector. An
  asset's address must be inside an approved, currently valid Scope Manager authorization (four-eyes, private,
  shared or documentation address space only). Nazar checks this when assets are assigned, every time the agent
  fetches its tasks and every time results arrive. Revoking the authorization stops the work at the next fetch.
- **The agent checks too.** It pings only unicast private, shared or documentation addresses (never loopback,
  link-local, multicast or public ones), with the system `ping` command and no raw-socket privilege. It sends one
  echo per target with a timeout, at most 8 targets at a time.
- **Results are bounded.** At most 200 per request. They are accepted only for assets currently assigned to that
  collector and observed within the last hour (2 minutes of clock skew). A resent batch is deduplicated by
  (asset, observed_at). Results that are refused are counted in the collector audit.
- **Revocation.** Revoking a collector clears its secret hash and its targets. The agent's next call gets 401,
  and the agent stops itself (exit code 4).

## Running an agent

Requirements: Python 3.10+ and the system `ping` (Linux, macOS or Windows). No packages.

```sh
# copy apps/api/sentinel_api/collector_agent.py to a machine inside the network, then:
NAZAR_URL=https://nazar.example.org/api NAZAR_ENROLLMENT_TOKEN=nze_... python3 collector_agent.py
```

Later starts need only `NAZAR_URL`; the secret is read from `NAZAR_STATE_FILE` (default
`./nazar-collector.json`). The URL must be `https://`. `NAZAR_ALLOW_HTTP=true` exists only for a lab.
Run it as a service (systemd, Task Scheduler) under an unprivileged account.

While Nazar is unreachable, up to 2000 results wait in memory and are resent later. The agent backs off from 10 s
up to 5 minutes.

## Where results show

- **`/collectors`:** each collector's state (waiting, online, not reporting, revoked), last report, host and agent
  version, and each assigned device's latest result and latency. Administrators assign devices, issue a new token
  and revoke the collector here. The audit lists who did what.
- **Alerts:** an unreachable device opens the same availability alert as the synthetic monitor. The next answer
  resolves it, and both are written to the activity log.

## API

| Who | Method and path | Purpose |
|---|---|---|
| member | `GET /collectors` | Collectors, targets with latest sample, real assets with their scope decision |
| admin | `POST /collectors` | Create; returns the enrollment token once |
| admin | `POST /collectors/{id}/token` | New token while still waiting for enrollment |
| admin | `PUT /collectors/{id}/targets` | Replace the assigned assets (≤ 50) |
| admin | `POST /collectors/{id}/revoke` | Revoke |
| admin | `GET /collectors/events` | Audit |
| agent | `POST /collector-agent/enroll` | Token → secret |
| agent | `GET /collector-agent/tasks` | In-scope targets, interval, timeout |
| agent | `POST /collector-agent/results` | Samples |

## Verified (2026-12-07, local Compose stack)

- `collectors-smoke.mjs`, with the test acting as the agent: the token works once; out-of-scope and excluded
  assets are refused; a session token is not a secret; down opens an alert and up resolves it; a resend is counted
  as a duplicate; unassigned and stale results are rejected; other tenants see nothing; revoking the scope empties
  the tasks; revoking the collector gives 401.
- **Real agent with real pings, through the web route:**
  - A Docker container on a private 172.x address answered: reachable, 0 ms.
  - An unused address in the same /24 did not answer, and that opened an alert.
  - The state file had mode 0600.
  - After the collector was revoked, the agent stopped by itself with exit code 4.
- Not verified: Windows and macOS `ping` output was tested with recorded output only (unit tests).
