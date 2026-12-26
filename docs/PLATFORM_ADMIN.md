# Platform administration

Step 2 of the owner expansion (`MASTER_PLAN.md`). A **platform operator** manages organizations, accounts and
the systems assigned to organizations from `/<locale>/platform`. Organization admins keep managing their own
organization as before.

## Granting operator rights
Operator rights are granted only on the server. No API route or web form can grant them, and an operator
cannot grant them to anyone else.

```sh
docker compose --env-file .env -f infra/docker/compose.yaml exec migrate python -m sentinel_api.accounts grant-operator alice
docker compose --env-file .env -f infra/docker/compose.yaml exec migrate python -m sentinel_api.accounts revoke-operator alice
```

## What an operator can do
| Action | Effect |
|---|---|
| Create an organization | Takes a short ID (`acme-bank`) and a display name. It can be renamed later. |
| Create an account | Sets username, organization (optional), role (admin or viewer) and experience mode. The response carries a **one-time password**, shown once. |
| Change an account | Organization, role or mode. Moving an account to another organization, or removing it from one, ends all of its sessions. |
| Disable or enable an account | Disabling ends every session at once. Sign-in then gets the same answer as a wrong password, so outsiders cannot tell which accounts exist. |
| Issue a one-time password | Replaces the password and ends all sessions. The person must choose a new password at the next sign-in. |
| Assign a system | Adds a web application, network, server or application to an organization, with its address or URL and environment. |

Guardrails:
- An operator cannot disable themselves, move themselves or reset their own password from the page.
- The overview shows counts per organization, never the organization's assets, incidents or logs.

## One-time passwords
- 20 random letters and digits, about 119 bits.
- Returned once to the operator's form, through a server action response. Never in a URL or cookie.
- Never written to the audit or activity log.
- While `must_change_password` is set, the session opens only `POST /auth/password`; every organization and
  platform route answers `403 password_change_required`. The web sends the person to
  `/<locale>/account/password`.
- Any signed-in person can change their password from the account menu. A change ends their other sessions.

## Sessions
- Each sign-in is added to a per-account index in Redis, so disabling, moving, resetting or changing a
  password ends every session.
- `GET /auth/me` also refuses disabled accounts. Any session that survived the Redis cleanup is rejected on its
  next request.

## Systems
- `systems` belong to one organization, with a unique name.
- Organization members can read them (`GET /systems`); organization admins can add or remove their own.
- Operators assign them to any organization (`POST /platform/systems`).
- The later web application testing and red team steps will work only on registered systems that an
  approved Scope Manager authorization also covers.

## Audit
- `platform_audit` records who did what to which target: organization, account and system actions.
- Changes that concern an organization also appear in that organization's activity log at level `security`.

## Tests
- `apps/api/tests/test_platform.py`: the operator gate, the one-time-password gate, validation, and that
  the operator flag cannot be smuggled in.
- `apps/web/scripts/platform-smoke.mjs`: end to end against the API. Covers access denial, organizations,
  one-time passwords, the forced change, systems tenant isolation, disabling (ends sessions), reset and
  detach, and checks that no password reaches the audit.
- `apps/web/scripts/platform-browser.mjs`: the operator issues an account in the UI, and the person is forced
  through the password form. A non-operator never sees the module.
