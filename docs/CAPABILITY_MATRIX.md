# Capability matrix

States: **Implemented** (code on main path) · **Tested** (automated test in CI) · **Simulated** (works on synthetic/mock data only) · **In development** · **Planned** · **Unsupported**.
Last updated with the Stage 1 QA audit (`qa/full-platform-audit`); defect detail is in [QA_AUDIT.md](QA_AUDIT.md) and [BUG_TRACKER.md](BUG_TRACKER.md).

| Area | Capability | State | Notes |
|---|---|---|---|
| Identity | Local accounts, Redis sessions, httpOnly cookie | Tested | Sprint 1 |
| Identity | Organization membership, admin/viewer RBAC, tenant isolation | Tested | Enforced in API |
| Identity | Experience-mode independence from RBAC | Tested | `experience.mjs` viewer test |
| Identity | Platform operators (CLI-granted): organizations, accounts, one-time passwords with forced change, disable / reset ending all sessions, platform audit | Tested | `PLATFORM_ADMIN.md`, `platform-smoke.mjs` |
| Identity | Systems and projects assigned to organizations (web apps, networks, servers) | Tested | Target registry for later web testing / red team |
| Identity | Self-service password change, ends other sessions | Tested | Account menu |
| Inventory | Asset CRUD, search, filters, history | Tested | |
| Inventory | Audit trail of manual asset changes | Tested | `/inventory/audit`, admin only |
| Ops | Activity log per organization: live page, filters, rotation, admin delete with reset audit | Tested | `ACTIVITY_LOG.md`, `logs-smoke.mjs` |
| UI | Cyberpunk Neon theme (default) with hover and glitch effects; reduced-motion safe | Tested | 9 themes, WCAG AA contrast test |
| Security | Web CSP and security headers; API security headers | Tested | `security-smoke.mjs`; CSP still allows inline scripts |
| Ops | Restart policies, collector heartbeat health check, graceful shutdown, DB-outage backoff | Tested | Fault tests in QA_AUDIT §5 |
| Inventory | Discovery | Simulated | RFC 5737 range only |
| Topology | Simulated graph, basic interactive view | Simulated | Links come from fixtures, not LLDP/CDP |
| Topology | LLDP/CDP verified links, VLAN, React Flow workspace | Planned | Release 2 |
| Monitoring | Scheduled checks, alert lifecycle, dedup, ack, audit events | Tested / Simulated | Mock ICMP results |
| Collector | ICMP / SNMPv3 | Simulated | No network traffic, fixture addresses only |
| Collector | Real ICMP agent: outbound-only, one-time enrollment, revocation, scope-bound targets, alerts | Tested | `COLLECTOR_AGENT.md`; smoke test in CI, live pings checked locally |
| Collector | Real SNMPv3 polling | Planned | Release 1, item 3 |
| UI | 3 experience modes, 8 themes, shell, palette, notifications | Tested | |
| UI | Easy / Professional / Expert dashboards on real API data | Tested | Labelled Synthetic while backend data is synthetic |
| UI | uz / en | Tested | Parity test; ru architecture ready, no translations |
| UI | One-click Markdown report | Tested | Built from caller's org data |
| UI | Custom dashboard builder, widget fullscreen, import/export | Planned | Phase D; roadmap page `/dashboards` |
| UI | Roadmap pages for the 10 modules not yet built (purpose, prerequisites, safety rules, links to live modules) | Tested | Labelled "Not working yet"; collect, scan and analyse nothing |
| UI | Persist mode per account (server-side) | Planned | Currently per-browser cookie |
| AI | Copilot panel (status, rules) | Implemented | Static panel; not yet wired to the gateway |
| AI | Gateway mock provider | Tested | Deterministic; used by CI |
| AI | Ollama adapter: health, models, capabilities, chat, embeddings, timeouts, queue | Tested (unit) | Live verification is manual, see `AI_KNOWLEDGE.md`; CI never calls a model |
| AI | Model Manager: status, per-org model selection, limits, usage and token metering | Tested | GPU share comes from Ollama `/api/ps`; no host GPU telemetry |
| AI | Knowledge upload (PDF, TXT), sandboxed parsing, chunking, dedup, delete | Tested | No OCR; DOCX/EPUB/HTML/MD/CSV/JSON planned |
| AI | pgvector + full-text hybrid retrieval, org isolation | Tested | Exact search; HNSW per model planned |
| AI | RAG answers with citations, evidence gate, injection withholding, confidence | Tested (mock) | Heuristic injection screen; not complete prevention |
| AI | External / hybrid routing, redaction, agents, typed tools | Planned | `ARCHITECTURE_V4.md` |
| AI | Knowledge versioning, Continuous Learning Center | Planned | `ARCHITECTURE_V4.md` §3 |
| AI | AI Security Shield | Planned | `ARCHITECTURE_V4.md` §2 |
| Lab | Security Lab | Planned | `ARCHITECTURE_V4.md` §4 |
| Metrics | Device problems from syslog (links, VPN, HA, routing, licences, CPU, memory, disk, power, fans, temperature), security posture, EPS, MTTD, risk matrix | Tested | `DASHBOARDS.md`; numeric CPU/RAM/traffic series need SNMPv3 (Release 1, item 3) |
| Security | Incidents: lifecycle with transition rules, notes, assignee, MITRE tags, from-alert creation, timeline, KPIs (MTTR) | Tested | `SECURITY_OPERATIONS.md`, `secops-smoke.mjs`, `secops-browser.mjs` |
| Security | Response playbooks: 6 built-in NIST SP 800-61 checklists, attached to incidents, audited step ticks | Tested | Human checklists only; Nazar executes nothing |
| Security | Vulnerability register: CVSS-derived severity, CVE/CWE validation, fingerprint dedup, SLA due dates, risk acceptance with expiry | Tested | Manual entry; scanners will write the same schema later |
| Security | MITRE ATT&CK matrix (14 tactics, 75 curated techniques) with incident and playbook coverage | Tested | Subset, not the full ATT&CK catalogue |
| Security | Syslog ingestion: separate UDP/TCP receiver, RFC 5424/3164/6587, allowlisted source networks (no cross-org overlap), per-source rate limit, retention and row cap, search | Tested | `SYSLOG.md`; UDP senders can be spoofed, TLS syslog planned |
| Security | SIEM correlation, threat hunting, threat intel | Planned | Honest roadmap pages (`/siem`, `/hunting`) |
| Pentest | Scope Manager: authorization records, four-eyes approval, scope check, revocation, audit | Tested | `SCOPE_MANAGER.md`; no tool runs |
| Pentest | Ownership proof for public targets, adapters (Nmap, ZAP, Greenbone, Nuclei, testssl.sh, Lynis, Trivy, Semgrep, Gitleaks, Garak, PyRIT) | Planned | Lifecycle, adapter contract and worker isolation in ARCHITECTURE_V4 §1 |
| DevSecOps | GitHub/GitLab, Semgrep, Trivy, Gitleaks, SBOM | Planned | Release 5 |
| Automation | Workflow engine, policy/approval engine, L1–L4 levels | Planned | Release 2–3; model in ARCHITECTURE_V3 |
| Commercial | Entitlements (Community/Professional/Business/Enterprise) | Planned | Release 5 |
| Integrations | FortiGate, Cisco, MikroTik, Sophos, Dell, Lenovo, ESXi, vCenter, Proxmox, Windows, Linux, UPS, SAN, NAS | Unsupported | None are implemented; none are presented as working |
