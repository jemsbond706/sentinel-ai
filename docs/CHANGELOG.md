# Changelog

## Unreleased

- Document the GitHub contribution workflow, product roadmap, implementation status, security requirements, deployment and AI integration.
- Add a local Compose update script that fast-forwards to an explicitly selected GitHub main commit and checks service readiness.
- Extend runtime artifact ignore rules and add CI secret scanning.
- Refresh the web lockfile to address security advisories in the development dependencies cross-spawn and minimatch.

## Existing milestones

- Sprint 4 added a tenant opt-in, socket-free collector with ICMP and SNMPv3 mock fixtures, auditing and dashboard status.
- Sprint 3 added scheduled synthetic monitoring, alert acknowledgment and recovery history.
- Sprint 2 added tenant-scoped inventory, topology, synthetic discovery and history.
- Sprint 1 established the Compose stack, local accounts, bilingual dashboard and CI.
