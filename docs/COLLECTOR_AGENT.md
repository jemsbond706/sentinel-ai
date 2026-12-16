# Collector agent (real ICMP reachability and SNMP v2c/v3)

A collector is a small agent inside a customer network that checks whether assigned devices answer one ICMP echo
per interval. It implements the pilot described in COLLECTOR_DESIGN.md for ICMP. Optionally it also reads four
system values over SNMP v2c or v3 (see "SNMP" below). Availability still comes from ICMP only.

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

## SNMP (optional)

The agent reads `sysName`, `sysDescr`, `sysObjectID` and `sysUpTime` (one GET per device per interval) from each
assigned device whose address a profile matches. Nazar recognises the vendor from `sysObjectID` and `sysDescr`
(MikroTik, Cisco, Fortinet, Palo Alto, Check Point, Huawei, Juniper and others) and shows it on `/collectors`.

**Credentials never leave the customer network.** They live in a local JSON file on the agent machine. Nazar
does not store them, does not send them and cannot read them; it only receives the four values. Results are
validated strictly: an unknown field such as `community` is refused.

```sh
pip install pysnmp==7.1.36          # the only package the agent needs, and only for SNMP
chmod 600 nazar-snmp.json           # the agent warns when other accounts can read it
NAZAR_URL=https://nazar.example.org/api NAZAR_SNMP_FILE=nazar-snmp.json python3 collector_agent.py
```

```json
{
  "profiles": [
    { "name": "core", "version": "v3", "match": ["10.10.0.0/24"], "username": "nazar-ro",
      "auth_protocol": "SHA-256", "auth_key": "…", "priv_protocol": "AES-128", "priv_key": "…" },
    { "name": "old-switches", "version": "v2c", "match": ["10.20.0.0/24"], "community": "…", "port": 161 }
  ]
}
```

- The first profile whose `match` networks contain the address is used. Devices that no profile matches are only
  pinged.
- v3 is authPriv only: `auth_protocol` is `SHA`, `SHA-256` or `SHA-512`, `priv_protocol` is `AES-128`,
  `AES-256` or `AES-256-C`, and both keys need at least 8 characters. `AES-256` derives its key the standard
  way (net-snmp, most Linux and appliance agents); `AES-256-C` is Cisco's key extension. The two differ only
  with `SHA` (SHA-1) authentication, so with `SHA-256` or `SHA-512` either works. Prefer v3; use v2c only for devices that cannot do v3.
- A bad profile file stops the agent at start (exit code 5) with the reason; secrets are never logged.
- Errors shown per device: `timeout` (no answer: SNMP off, ACL, wrong community), `auth` (v3 user or keys do not
  match), `error`, and `unavailable` (pysnmp not installed). After a failed read the last good values stay visible.
  Changing a device's address clears its SNMP values. A sysObjectID that is not an OID is dropped, not the batch;
  if Nazar still refuses a batch for its content (HTTP 400, 413 or 422), the agent logs it and drops that batch so
  later results keep flowing. Only the results endpoint accepts large bodies (256 KiB); enrollment is limited to 8 KiB.

Read-only SNMPv3 on common devices (allow only the agent's address; replace the keys):

| Device | Commands |
|---|---|
| MikroTik RouterOS 7 | `/snmp community add name=nazar-ro security=private authentication-protocol=SHA1 encryption-protocol=AES authentication-password=… encryption-password=… addresses=<agent-ip>/32 read-access=yes write-access=no` then `/snmp set enabled=yes` (profile: `SHA`, `AES-128`) |
| Cisco IOS / IOS-XE | `snmp-server group NAZAR v3 priv access 99`, `snmp-server user nazar-ro NAZAR v3 auth sha … priv aes 128 …`, `access-list 99 permit <agent-ip>` (profile: `SHA`, `AES-128`) |
| FortiGate (FortiOS 7) | `config system snmp user` → `edit nazar-ro` → `set security-level auth-priv`, `set auth-proto sha256`, `set auth-pwd …`, `set priv-proto aes`, `set priv-pwd …`, `set notify-hosts <agent-ip>`; allow SNMP on the interface: `set allowaccess ping snmp` |
| Palo Alto PAN-OS | Device → Setup → Operations → SNMP Setup: V3, view `iso` (1.3.6.1), user with SHA-256 / AES-128; allow SNMP in the management interface profile with the agent's address in Permitted IP |
| Check Point Gaia | `set snmp agent on`, `set snmp agent-version v3-Only`, `add snmp usm user nazar-ro security-level authPriv auth-pass-type SHA256 auth-pass-phrase … privacy-pass-type AES128 privacy-pass-phrase …` |
| Linux (net-snmp) | `createUser nazar-ro SHA-256 "…" AES "…"` and `rouser nazar-ro priv` in `snmpd.conf` |

Exact menu names change between versions; check the vendor's guide for your release.

## Where results show

- **`/collectors`:** each collector's state (waiting, online, not reporting, revoked), last report, host and agent
  version, and each assigned device's latest result and latency, plus the SNMP version, vendor, sysName,
  uptime or SNMP error when the agent reads SNMP. Administrators assign devices, issue a new token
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

## Verified (2026-12-15): SNMP

- Agent against a real net-snmp 5.9 daemon on a private 10.x address, through pysnmp 7.1.36: v2c and v3
  (SHA-256/AES-128) both read sysName, sysDescr, sysObjectID and uptime; a wrong v3 key gave `auth`; an
  address with no daemon gave `timeout`; a full agent cycle sent ping and SNMP values together, with no secret
  in the payload.
- `collectors-smoke.mjs` (Compose): a result with SNMP values shows the vendor (MikroTik from sysObjectID) on
  `/collectors`; a later failed read keeps the last good values; a result carrying a `community` field is refused.
- Not verified on real MikroTik, Cisco, FortiGate, Palo Alto or Check Point hardware: the vendor commands above
  come from vendor documentation, and vendor recognition from `sysObjectID` prefixes is tested with unit tests.
- Also fixed: the API limited every request body to 8 KiB, so a queued batch of results could never be sent.
  Agent routes now accept 256 KiB, and the agent splits batches at 200 KiB.
