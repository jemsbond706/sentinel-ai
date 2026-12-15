# Sentinel AI security requirements

- Keep real `.env` files, API keys, passwords, tokens, customer credentials, private network configurations, private logs and assessment results out of Git. Keep uploaded documents, model weights, database contents and Docker volumes outside the checkout. Track only sanitized fixtures and blank environment templates.
- Inspect staged changes, untracked filenames and commits awaiting push. Run Gitleaks against relevant history with redaction. If a credential was published, revoke or rotate it and handle history remediation with the repository owner.
- Preserve isolation at the API, database and worker layers. Derive tenant scope from authenticated membership, enforce RBAC, maintain audit records and test cross-tenant boundaries.
- Keep PostgreSQL, Redis, collector control and local AI ports private. Protect user-facing production traffic with TLS and secure cookies. Use least-privilege service identities and secret injection.
- Keep automated collection tests synthetic. Gate production integrations on authorization, scoped credentials and customer-approved configuration.
- Treat uploaded material and model output as untrusted. Enforce tenant access and redaction before retrieval or external provider calls. Require explicit tenant opt-in and human review for actions with operational impact.
- Review dependency audit findings and CI outcomes before approving releases. Store backups privately and verify restores in an isolated environment.
