# NAZAR packages and offline licence

Status: **architecture and verification built and unit-tested; enforcement not built; contents of the packages are a
draft for the owner to confirm.** There are no prices, no billing and no paid service anywhere in Nazar.

## Packages

`apps/api/sentinel_api/editions/editions.json` names four packages — `community`, `starter`, `business`, `enterprise` —
each with a list of feature groups (`core`, `blue`, `system`, `red`, `ai`, `command_center`, `grc`, `mssp`) and limits
(`users`, `devices`, `units`, `organizations`). `null` means no limit is set; every limit is `null` in the draft.
An installation may replace the file as a whole with `NAZAR_EDITIONS_FILE`; a file with a mistake is refused and the
built-in one is used.

## Licence manifest

A JSON file on the installation's own disk (`NAZAR_LICENSE_FILE`):

```json
{"format": 1, "licence_id": "...", "customer": "...", "edition": "business",
 "not_before": "2027-01-01T00:00:00+00:00", "expires_at": "2028-01-01T00:00:00+00:00",
 "features": ["grc"], "limits": {"users": 50}, "signature": "<base64 Ed25519>"}
```

- The signature covers the manifest without `signature`, as JSON with sorted keys and no spaces.
- Trusted public keys (base64, raw 32 bytes, several allowed for rotation) come from `NAZAR_LICENSE_PUBLIC_KEYS`.
  The private key is never in the repository, the image or the installation.
- Checked on every question, from disk, with no network call: no licence server, no telemetry.
- `features` add to the package; `limits` replace the package's values.

| State | Meaning | Runs as |
|---|---|---|
| `VALID` | Signed by a trusted key, well formed, inside its dates | the named package |
| `NO_LICENCE` | No file | community |
| `NO_TRUSTED_KEY` | No usable public key configured | community |
| `BAD_SIGNATURE` | Changed after signing, or signed by someone else | community |
| `INVALID` | Not JSON, too large, unknown package/feature/limit, bad dates | community |
| `NOT_YET_VALID`, `EXPIRED` | Outside its dates | community |

`GET /license` (administrators) shows the state, package, features, limits and `"enforced": false`.

## Not built (owner decisions)

- What each package really includes and its limits.
- Enforcement: hiding modules or refusing to exceed a limit by package. Today every installation keeps every module,
  as before; per-organization switches (`features.py`) are unchanged.
- The issuing tool and custody of the signing key. Tests make a throwaway key pair in memory.
- A licence page in the web interface.
