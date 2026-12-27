# Known limitations

These are true for the current code. Each item is either planned or needs an owner decision.

- **Real devices: reachability only.** A collector agent (docs/COLLECTOR_AGENT.md) pings assigned devices inside
  an approved scope. Discovery, topology, SNMPv3 metrics and the synthetic monitor still run on fixtures in the
  RFC 5737 range. Adding an asset stores a name and an IP; it does not connect to it.
- **Vendor integrations are syslog-only.** Attack and device-health events from FortiGate, Palo Alto, Cisco,
  Sophos, Suricata/Snort, CEF senders, MikroTik, Huawei, Juniper and generic devices are recognised from syslog
  (docs/SIEM_AND_AI_AGENT.md). Nazar does not log in to devices: there are no API/SSH connectors, no config
  backups and no automatic blocking. Blocks are proposed and a person applies them.
- **AI answers are advisory.** The injection screen is heuristic, and the 4B development model can
  paraphrase loosely. Answers cite sources so a person can check them. Uploading documents does not train
  the model.
- **CPU-only AI is slow.** About 10–13 s per answer with qwen3:4b on the development laptop.
- **CSP allows inline styles** (`style-src 'unsafe-inline'`), because charts and React set them on elements.
  Scripts need the nonce of the answer (`apps/web/proxy.ts`).
- **Tenant isolation is enforced in application queries**, not yet by PostgreSQL row-level security.
- **No backups, restore drill, TLS termination or central logging** in the Compose setup.
- **Single-node only.** One API process, one collector worker, no high availability.
- **No MFA or SSO.** Local accounts only, with rate-limited login.
- **Documents stuck in `processing`** after an API restart are recovered only when an administrator
  presses Reindex (after 10 minutes), not automatically.
- **Ollama on the host is not supported** from Docker Desktop containers; use the Compose profile.
- **Activity log messages are English.** Levels and areas are translated in the UI; message text is
  not. Failed sign-ins for usernames that do not exist are not logged, because they belong to no
  organization.
