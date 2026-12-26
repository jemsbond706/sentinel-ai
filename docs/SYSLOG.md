# Syslog ingestion

Status: implemented and tested (`test_syslog.py`, `syslog-smoke.mjs`, `secops-browser.mjs`). This is the
first real log source; SIEM correlation and threat hunting will build on its message store.

## Architecture

- **Receiver** (`sentinel_api.syslog_receiver`) runs in its own `syslog` container, so a message flood can
  never slow the API. One unprivileged port (5514) for UDP and TCP. Container: read-only root, no
  capabilities, `no-new-privileges`, networks `data` (database) and `ingest` (only for the published port).
  It is never on the web network (checked in CI).
- **Host port** binds to `127.0.0.1:5514` by default. To accept real devices set `SYSLOG_BIND` to a LAN
  address (and `SYSLOG_HOST_PORT=514` if the devices cannot use another port), then open the host firewall
  for those devices only.
- **API** `/syslog/sources` (list, create, enable/disable, delete) and `/syslog/messages` (read-only
  search). Web page `/syslog`.

## Who may send

A message is stored only when the sender's address is inside an **enabled source network** registered by an
administrator. Everything else is dropped before parsing and counted; the receiver logs the top unregistered
senders once a minute (stdout, not stored).

- Networks may not overlap **across all organizations** (PostgreSQL exclusion constraint), so a sender maps
  to exactly one organization. A refused overlap says only `network_overlaps`, never whose network it is.
- At most `/16` for IPv4 and `/48` for IPv6; unspecified, multicast and broadcast ranges are refused;
  host bits must be zero. At most 100 sources per organization.
- At write time the insert re-checks that the source still exists, is enabled and covers the sender, so a
  source removed a moment ago cannot receive messages.
- Multi-tenant limit: mapping by sender address assumes the organizations on one Nazar do not share
  address space. Two tenants that both use `192.168.1.0/24` cannot both register it; the first one wins and
  the second gets `network_overlaps`. Separate tenants with overlapping private ranges need a per-tenant
  receiver port or a site collector (planned), not a looser rule.
- UDP sender addresses can be spoofed. The allowlist limits who can write, it is not authentication. Use
  it on trusted networks, or TLS syslog through a relay (planned).

## Limits (environment variables, bounded)

| Variable | Default | Meaning |
|---|---|---|
| `SYSLOG_RATE_PER_SOURCE` / `SYSLOG_BURST_PER_SOURCE` | 50 / 500 | Token bucket per source; excess is dropped and counted (`dropped`) |
| `SYSLOG_MAX_PENDING` | 20 000 | Bounded in-memory queue between socket and database |
| `SYSLOG_RETENTION_DAYS` | 30 (1–365) | Hourly deletion of older messages, in 5 000-row batches |
| `SYSLOG_MAX_MESSAGES_PER_ORG` | 1 000 000 | Oldest messages beyond the cap are deleted hourly |
| `SYSLOG_MAX_TCP_CONNECTIONS` | 200 | Extra connections are closed; the count is logged once a minute |

Messages are cut at 8 192 bytes. A TCP connection is idle-closed after 120 s; a bad octet count closes it.

## Parsing

RFC 5424 (with structured data kept at the start of the message), RFC 3164 (with or without hostname, tag
and PID; the year is inferred and the zone assumed UTC), otherwise `raw` with the priority if present
(default `user.notice`). RFC 6587 TCP framing: octet counting and newline. Device timestamps more than a day
in the future or before 2000 are ignored. Invalid UTF-8 is replaced, control and bidirectional-override
characters become spaces. Messages are stored as data and rendered as plain text; `<script>` stays text.

## Reliability

Inserts are batched (up to 1 000 rows, at least once a second) in arrival order. If the database is down,
the batch and counters are put back in the queue and retried with backoff; only what no longer fits in the
bounded queue is lost, and that is logged. Tested by stopping PostgreSQL for 15 s during ingestion on the
isolated QA stack: 20 of 20 messages were stored after recovery. The receiver writes a heartbeat row; the
page shows "Offline" when it is older than 60 s.

## Measured on the QA stack (WSL2, Docker Desktop, 2026-12-06)

| Check | Result |
|---|---|
| 50 000 UDP datagrams from an unregistered sender | All dropped; API answered in 0.02 s during the flood |
| 30 000 UDP datagrams from one registered source | 504 stored (burst + rate), 7 976 counted as dropped; the rest were lost in the kernel socket buffer before reaching the receiver, as UDP allows |
| Malformed TCP (bad octet counts, 20 KB of NUL, 50 KB line) | Connection closed or line cut at 8 KB; the next line on the stream was still stored |
| 300 simultaneous TCP connections | Connections above 200 refused; receiver stayed healthy |
| PostgreSQL stopped for 15 s | No loss (20/20), receiver stayed healthy |

## Not yet

TLS syslog (RFC 5425), RELP, per-device parsers (FortiGate key=value, Cisco mnemonics), full-text index,
alert rules on messages (SIEM), export. Search is a case-insensitive substring match bounded by the 2 s
statement timeout.
