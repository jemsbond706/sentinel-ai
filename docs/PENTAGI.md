# PentAGI — Red Team integration

PentAGI is an independently deployed project ([upstream repository](https://github.com/vxcontrol/pentagi)).
The status API contract was checked against upstream commit
`bfe9bf15a5748c71d265cad6c1ef8eab293ce98b`. This connector does not bundle upstream code or
models, provision infrastructure, launch assessments, proxy prompts, or import evidence.
Its API contract is covered with synthetic HTTP fixtures, not a live PentAGI server.

## Deployment boundary

An autonomous assessment engine must not be placed on Nazar's shared or production networks.
Use the upstream [installation documentation](https://github.com/vxcontrol/pentagi/blob/main/README.md#quick-start)
for a separate authorized test lab after reviewing its deployment requirements and license.
Do not mount a PentAGI Docker socket in Nazar, share Nazar's database, or expose the worker
to operational assets. Restrict outside access and outbound network traffic at the lab
firewall to explicitly approved lab assets; keep scope and stop controls outside the agent.
Do not treat Nazar's scope approvals as enforcement inside PentAGI. A deployment and any
assessment require the asset owner's authorization.

Use a dedicated PentAGI account with only the necessary view permission (`flows.view`, not
`flows.admin`), scoped to the single Nazar organization. PentAGI returns only flows visible
to that account; an empty list is valid. Never use a shared administrator token. Enforce the
account and network boundary on the upstream system. For self-hosted TLS, mount a trusted
CA bundle via Nazar's existing read-only `/certs` mount; never disable TLS verification.

## Enable the connector

The deployment operator configures the private environment (never commit or send secrets
through chat). The connector is disabled by default. Use the organization UUID from the
Nazar operator/organization settings and the dedicated upstream account's API token.
Example, replace placeholders locally:

```dotenv
PENTAGI_ENABLED=true
PENTAGI_ORG_ID=<organization UUID>
PENTAGI_URL=https://<isolated lab API hostname>
PENTAGI_TOKEN=<dedicated account API token>
PENTAGI_CA_FILE=
```

Set the optional CA path, for example `/certs/pentagi-ca.pem`, only if required.
Allow the Nazar API network to reach the selected HTTPS origin on the configured port,
and only that lab API endpoint through network controls. Do not add a public PentAGI port
to Nazar's Compose file. After review and approval, recreate the API service using
the existing deployment procedure so it picks up the environment settings.

Open Red Team → PentAGI. Users with organization-wide Red Team view access in the
configured organization can see up to 25 visible flows, their ID, status, and timestamps.
The IDs are strings to preserve their full precision. Refresh reads the current page of
upstream data (default upstream sort by descending ID). No session targets, titles,
command text, model input/output, secrets or tool output are returned.

Unconfigured, authentication failure, connection failure, malformed data and rate limit
are shown explicitly. A Redis-backed three-second per-organization throttle fails closed.
No redirects, ambient proxies, arbitrary endpoints, or write methods are accepted.
The connector does not automatically publish results in the SIEM or create incidents.
Use the existing Pentest center for separately reviewed supported report formats.

## Verification

Run the API's normal permission and unit tests (including `test_pentagi.py`), lint and
the web build. In an authorized lab, verify the connector initially shows “Not configured,”
then shows a known flow in the configured organization and no data in another organization.
Verify that stopping the upstream endpoint displays an unavailable state. Rotate the
upstream token by updating the deployment secret and restarting only the API service.
