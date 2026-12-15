# Release roadmap and prioritized backlog

Supersedes nothing in MASTER_PLAN.md; refines its sprint sequence with the V3 product direction (automation first). Capability status lives in CAPABILITY_MATRIX.md.

## Release 1 — Enterprise UI, experience modes, real infrastructure monitoring
Done on `feature/enterprise-ui-v2`: design system, 8 themes, shell, command palette, 3 modes, 3 dashboards, honest data states, notification centre, report export, tests, CI screenshots.
Remaining (ordered):
1. Server-side user preferences (`user_preferences` table, `GET/PUT /preferences`, validated enum, per account) — replaces cookie as source of truth.
2. ~~Real ICMP collector (agent, outbound-only, enrollment token + revocation)~~ — done: `/collectors`, docs/COLLECTOR_AGENT.md. The mock collector stays for CI and the lab fixtures.
3. Real SNMPv3 polling: CPU/RAM/storage/interface counters stored in a time-series table (partitioned `monitoring_metrics`), retention policy.
4. Topology workspace with React Flow; verified (LLDP/CDP) vs manual vs inferred edges.
5. Device detail page (tabs), alert management page (filter, bulk ack), table virtualisation.
6. Accessibility audit (axe in CI), Russian dictionary.

## Release 2 — Integration framework, diagnostics, basic automation
1. Integration contract + registry (see ARCHITECTURE_V3 §4); first profiles: Linux (SSH-less via agent), Windows (WMI/WinRM agent), MikroTik/FortiGate/Cisco read-only SNMP/API.
2. Diagnostics: ping/traceroute/DNS/TLS from collector, results stored as evidence.
3. Workflow engine v0: scheduled/event triggers, metric condition, notification, report nodes; dry-run; L1/L2 only.
4. Notification engine (email, Telegram, webhook) with rate limits and templates.

## Release 3 — AI Copilot, approval engine, workflow studio
Policy + approval engine; typed agent tools; AI gateway providers (Ollama, external, hybrid) with redaction; Copilot wired to real context; visual workflow builder; L3 execution.

## Release 4 — Cyber defense and authorized assessment
Log ingestion/normalisation, event store with provenance, correlation, incidents, MITRE mapping, IOC/threat-intel feeds; assessment orchestration (scope, authorization proof, allow-lists, quotas) with Nmap/ZAP/Greenbone/Nuclei/testssl.sh adapters running in isolated workers.

## Release 5 — DevSecOps, commercial, enterprise deployment
GitHub/GitLab apps, Semgrep/Trivy/Gitleaks/ZAP adapters, SBOM, remediation PRs; entitlement service; private/isolated deployment packaging; L4 for allow-listed low-risk actions. Review third-party licences (Trivy: Apache-2.0, Semgrep CE: LGPL-2.1, Gitleaks: MIT, ZAP: Apache-2.0, Nmap: NPSL — **restrictive for redistribution**, Greenbone: AGPL) before bundling anything; prefer invoking user-installed tools.
