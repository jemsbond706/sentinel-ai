# NAZAR federated SOC architecture

How one central Nazar keeps an honest picture of several attached SOCs, sites and security zones.
Code: `apps/api/sentinel_api/grc.py`, `grc_store.py`, `grc_policy.py`; tables: migration `052_grc.sql`.

**Status: built and contract-tested on synthetic units only. No real SOC was attached** — no credential, address or
link was available. Nothing here is `LIVE_VERIFIED`.

## The registry

`organization → SOC → site → security zone`, kept in `grc_units` ("Biriktirilgan SOC va obyektlar", `/command/soc-units`).
Systems and devices are not copied into it: a unit points at a part of the organization (`org_units`) and the devices of
that part (`assets.unit_id`) are its devices.

| Field | Meaning |
|---|---|
| `code` | Permanent identifier, unique in the organization (`SOC-A`). Kind, code, mode and parent never change. |
| `owner`, `lead`, `contact` | Owner, the person answering for the SOC, how to reach them. |
| `authorization_ref` | The document that attaches this unit (number only; the document stays where it is). |
| `criticality`, `classification` | low…critical; public…restricted. |
| `mode` | `local` — its records are in this Nazar; `remote` — another installation, known only by signed summaries. |
| `org_unit_id` | The part of the organization whose devices are this unit's (local units only). |
| `state` | `onboarding → active ⇄ suspended → offboarded` (offboarded is final). |
| `freshness_minutes` | How old the newest verdict may be before the unit counts as silent. |
| `demo` | Synthetic unit; shown with a DEMO mark everywhere. |

The number of SOCs is not fixed anywhere in code.

## Onboarding and offboarding

A unit becomes `active` only when it has an owner, a lead, an authorization reference and at least one profile in force
assigned to it; a remote unit also needs its exchange key. Otherwise `409 onboarding_incomplete` names the gaps.
Offboarding withdraws its assignments, destroys its key and keeps what was recorded as history; it cannot return.

## Who sees what

- A person who answers for the whole organization sees every unit.
- A person limited to parts of the organization (`member_units`) sees the units tied to those parts and whatever stands
  under them, **read-only**: lists, heatmap, detail, corrective actions and the conclusion are filtered; every change and
  every decision is refused (`403 scope_not_supported`). Organization-wide controls are not shown to them.
- Another organization sees nothing (row-level security plus `org_id` in every query). A foreign id is a 404.

Proved by `tests/test_grc_live.py` with two synthetic SOCs, two sites and two zones.

## A silent SOC is never "healthy"

Link state is computed, never stored: `NOT_CONNECTED` (no verdict ever), `CONNECTED` (newest verdict inside
`freshness_minutes`), `STALE` (older), `OFFBOARDED`. A stale unit keeps its **last verified picture**, and every result
past its expiry reads `STALE` whatever it said — so it adds nothing to "passed" and shows as not known. The head's
conclusion names silent units; agent C01 reports them and answers `evidence_insufficient` when no working unit reports.

## Remote units: signed summaries, not a tunnel

The centre does not judge a remote unit and opens no connection to it. The unit's own Nazar exports a summary
(`POST /command-center/grc/export/summary`); a person carries it; the centre imports it
(`POST /command-center/grc/units/{id}/import`). This also works for an isolated zone — **Nazar does not bridge networks.**

A summary (`nazar-grc-summary/1`) holds: unit code, sequence number, time, profile (key, version, digest), counts, and
per control `verdict`, `checked_at`, `expires_at`. **Nothing else**: no evidence, names, addresses, logs, PCAP,
configuration or credentials. Any extra field is refused before the signature is even checked.

Checks on import, all or nothing:

| Refusal | Why |
|---|---|
| `bad_format`, `unknown_field` | Not the agreed shape, or data beyond the agreed fields. |
| `bad_signature` | HMAC-SHA256 with the unit's exchange key does not fit, or the content was changed. |
| `wrong_scope` | Signed for another unit. |
| `stale_sequence` | A number already taken or older (the same package again is `duplicate`, written once). |
| `from_future`, `bad_times` | Times that cannot be. |
| `profile_mismatch`, `unknown_control` | Not the profile version in force for that unit here. |
| `not_remote`, `unit_not_active` | Wrong kind of unit, or not active. |

The exchange key is per unit, generated or supplied once, shown once, stored encrypted (`vault.py`, `NAZAR_SECRET_KEY`)
and never returned again. Imported results carry `source = import`, reason `imported` and no evidence.

## Not built

- No automatic transport between installations (by design for now: export/import by a person).
- No asymmetric signatures; the key is shared between the two sides.
- No notification channel for a critical FAIL or a silent unit beyond the pages, agents C01/C03 and the activity log.
- Site/zone level profiles are assigned like any other; there is no inheritance of assignments from SOC to zone.
