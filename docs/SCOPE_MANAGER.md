# Scope Manager

Security assessment is allowed only against targets covered by a **written, approved and currently
valid authorization**. The Scope Manager stores those authorizations and answers one question:
*may this target be assessed right now?* It never scans, connects to, or resolves a target. It is the
gate that every future assessment tool (Pentest Center, `ARCHITECTURE_V4.md` §1) must pass first.

## Lifecycle

1. **Draft**: an administrator records the title, asset owner, legal basis (own assets, written
   contract, or internal policy), an optional SHA-256 of the signed document (the file itself is not
   stored), the validity period (at most 366 days), the maximum request rate, an optional daily UTC
   time window, the targets in scope, and exclusions. They also confirm that written permission exists.
2. **Approve**: a **different** administrator reviews the document and approves the draft. The
   four-eyes rule is enforced by the API and by a database `CHECK`. An organization with only one
   administrator cannot approve anything, on purpose.
3. **Active / scheduled / expired**: computed from the validity period.
4. **Revoke**: any administrator can revoke, with a reason. Approved and revoked records are evidence
   and cannot be deleted; only drafts can.

Every step is written to `scope_events` (PostgreSQL) and to the activity log.

## Target rules (`scope_policy.py`)

| Accepted | Refused |
|---|---|
| RFC 1918 (`10/8`, `172.16/12`, `192.168/16`), CGNAT `100.64/10`, documentation ranges (`192.0.2/24`, `198.51.100/24`, `203.0.113/24`), IPv6 ULA `fc00::/7` and `2001:db8::/32` | Every public address (`public_address`), loopback, link-local, multicast, IPv4-mapped IPv6 |
| Networks no larger than `/16` (IPv4) or `/64` (IPv6) | Larger ranges (`too_broad`) |
| Hostnames ending in `.internal`, `.lan`, `.local`, `.home.arpa`, `.test`, `.example` (subdomains included) | Public domains (`public_hostname`): ownership proof (DNS TXT or HTTP token) is not implemented yet |

## Scope decision (`POST /scope/check`)

A target is **authorized** only when it lies entirely inside an included target of an approved
authorization that has started, has not expired, is inside its time window, and does not overlap any
exclusion. Otherwise the answer names the most specific reason: `excluded`, `outside_window`,
`expired`, `not_yet_valid`, `revoked`, `not_approved`, `not_in_scope`, or a target-rule code.
Every organization sees only its own authorizations.

## API

| Method | Path | Role |
|---|---|---|
| GET | `/scope/authorizations` | member |
| POST | `/scope/authorizations` | admin (creates a draft) |
| POST | `/scope/authorizations/{id}/approve` | admin, not the drafter |
| POST | `/scope/authorizations/{id}/revoke` | admin |
| DELETE | `/scope/authorizations/{id}` | admin, drafts only |
| POST | `/scope/check` | member |
| GET | `/scope/events` | admin |

## Tests

`apps/api/tests/test_scope.py` (15: target rules, decisions, windows, exclusions, API RBAC and
validation), `apps/web/scripts/scope-smoke.mjs` (four-eyes with two real administrators, isolation,
revocation, audit), and the Scope Manager browser test.
