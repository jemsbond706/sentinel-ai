# Passive web checks (OWASP ZAP)

Nazar checks registered web applications for common security weaknesses **without attacking them**:
OWASP ZAP (Apache 2.0, separate container) crawls the site briefly with GET requests and applies its
passive rules to the answers — missing security headers (CSP, clickjacking, MIME sniffing), cookie flags,
version leaks, missing anti-CSRF tokens, outdated libraries and similar.

Never: active scanning, fuzzing, form submission, password guessing, exploitation. This is AI/automation
tier 2: a person (organization admin) decides each check; Nazar runs it inside the approved scope.

## Start

```bash
# .env
ZAP_API_KEY=$(openssl rand -hex 24)
docker compose --env-file .env -f infra/docker/compose.yaml --profile webscan up -d
```

## Use

1. Register the application under **Tizimlar** with type **veb ilova** and its address
   (`http://portal.lab.internal/` or `https://10.0.0.5/`).
2. In **Ruxsat doirasi** create an authorization that includes its host, and have a second admin approve it.
3. Open **Red Team → Veb tekshiruv** and press **Passiv tekshirish**. Results appear in a minute or two:
   one finding per rule with severity, number of pages, an example address, evidence and how to fix it.

## Guards (all enforced on the server)

| Guard | Where |
|---|---|
| Only `web_app` systems, http(s) address, no credentials in the URL | API, when queuing |
| Host inside an approved, valid, in-window, non-excluded scope authorization; public addresses and public host names are never allowed | API when queuing **and** worker right before the first request |
| Host name must resolve only to allowed private ranges (no DNS tricks; 127.0.0.1, 169.254.x and public IPs refused) | worker |
| ZAP in *protected* mode with only the target origin in scope; crawl limited to that scheme, host and port, depth 5, 50 children, 2 minutes | worker |
| Forms are neither processed nor submitted; no Referer header | worker |
| Rate limit: the authorization's `max_rps`, at most 5 requests per second, one crawler thread | worker (ZAP rate-limit rule) |
| The worker's ZAP client refuses the active scanner, fuzzer, brute-force and script APIs | code + unit test |
| Admins only (viewers see results); one running check per system; 20 checks per organization per day | API |
| Every queue, refusal, start and result goes to the activity log and the scope authorization history | API + worker |
| Every request leaves through a gate in the worker (`egress.py`): the address is pinned when the check starts, any other host, port or address gets 403 | worker + Compose network |
| The authorization is asked again every few seconds. Revoked, expired or not answerable: the gate closes first, then the crawl, and the check is `stopped` | worker |

ZAP has no host port and its API key is known only to the worker. Its network is internal: without the gate it
reaches nothing. Tested with a real ZAP 2.16.1 (`tests/test_webscan_real.py`, CI job `webscan`).

## Verified (lab, 2026-12-06)

On the isolated QA stack against a lab site (`portal.lab.internal`):
- not in scope → refused (`not_in_scope`);
- a draft authorization → refused (`not_approved`);
- a viewer → 403;
- once approved → queued;
- a second request → `already_queued`.

The check crawled 5 pages, and the target saw only `GET` requests (`/`, `/docs/`, `/login.html`,
`/robots.txt`, `/sitemap.xml`; no POST). It reported 3 medium findings (CSP, anti-clickjacking, anti-CSRF)
and 2 low findings (server version leak, X-Content-Type-Options).
