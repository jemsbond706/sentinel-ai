# Nazar — Master Product & Engineering Plan
Status: planning baseline, 2026-11. Owner: solo founder. Repository: jemsbondd/sentinel-ai.

## Mission
Build a modular, secure, self-hostable, AI-assisted IT infrastructure monitoring and blue-team security platform for SMEs first, extensible to enterprise. Target international adoption with Uzbek-first documentation and English-ready UI. Product must deliver value without AI or an Internet connection where applicable.

## Constraints and deployment
- Solo advanced developer, 3–4 hours/day; maximum operating/development budget 1,500,000 UZS/month; prefer free/open-source tools and local laptop development. No purchases, deployments, or billable API calls without explicit owner approval.
- Development laptop: Windows, Acer Predator PH315-55, Intel i7-12700H, 40 GB RAM, RTX 3060 Laptop GPU 6 GB, ~1.38 TB storage. WSL2 Ubuntu + Docker Desktop + VS Code; GitHub and Codex Cloud from Android phone. Use Windows NVIDIA WSL GPU integration later for local inference testing.
- Production goal: hybrid deployment. Lightweight cloud control plane where appropriate; collectors and sensitive workloads run inside customer networks; full on-prem option for enterprise. Design collector outbound-only connectivity and secure enrollment. Never expose Ollama, databases or collector control ports publicly.
- First prototype runs on laptop, no VPS/GPU rental required. Pilot cloud candidate 8 shared vCPU / 16 GB RAM / ~160 GB SSD, subject to benchmark; NOT sufficient for high-volume SIEM or production GPU inference. Later add a separate GPU host without rewriting core application.

## Architecture (MVP)
Monorepo:
- apps/web: Next.js TypeScript responsive dashboard, accessible and polished, mobile-first navigation.
- apps/api: FastAPI Python REST/OpenAPI, authentication, organization/site/asset, monitoring, alerts, reporting, audit logs.
- services/collector: Linux agent with scoped discovery and metrics. Outbound TLS, least privilege, signed enrollment, configurable scan scope and rate limits.
- services/ai-gateway: provider-agnostic AI API with Ollama/local and external provider adapters, policy routing, redaction, tenant quotas, metering, timeouts, circuit breakers. Mock provider for offline tests.
- packages/shared: shared schemas/contracts as needed.
- infra/docker: Docker Compose for local PostgreSQL, Redis, backend, frontend, worker; health checks and persistent volumes.
- docs: architecture, security, setup, roadmap, operations and user guides.
Initially use modular monolith rather than many independent microservices. Avoid Kubernetes and heavyweight search/analytics in MVP. Add queue workers and storage partitions as required by measured volume.

## Core product domains
1. Tenant/org, sites, RBAC, login, MFA-ready architecture, audit trail.
2. Asset inventory/CMDB with manually added assets and authorized discovery; host/IP/MAC/vendor, lifecycle, relationships.
3. Network topology with interactive graph; SNMPv3 and ICMP initially, LLDP/CDP where supported, no unsupported certainty in inferred links.
4. Monitoring: ping, TCP/HTTP checks, basic SNMP metrics, uptime, alert deduplication, Telegram/email notifications, scheduled reports.
5. Security posture: configuration checks, basic risk findings, vulnerability inventory via approved integrations; never run intrusive scans without explicit authorization.
6. Later: syslog ingestion, SIEM connectors, detection rules, incident management, ITSM, automation/runbooks, web security checks, CCTV/NVR integrations, security analytics, multi-site and enterprise integrations.
7. Integration roadmap: FortiGate, FortiAnalyzer, Cisco switches, Zabbix, Wazuh, VMware, SNMPv3, syslog, webhooks; use documented APIs and test fixtures.
8. Community and paid Starter/Business/Enterprise capabilities must be cleanly separable; do not hard-code pricing or license checks into core monitoring.

## Hybrid AI
- AI is optional and advisory; alerts, detection and monitoring must work without LLMs.
- AI Gateway provides: alert explanation, log summarization, investigation suggestions, asset summaries, report drafts, safe natural-language querying with RBAC and source references.
- Initial local tests: quantized small Qwen family models via Ollama, CPU or RTX 3060 6 GB VRAM; measure actual latency, memory and throughput rather than promising performance. Larger models run on future separate GPU node.
- External API is opt-in per tenant; never send sensitive raw logs, credentials, PII, secrets or customer data without policy/consent. Redact and minimize; no automatic fallback from private/local to cloud when prohibited.
- Enforce per-tenant request/token/cost limits, prompt-injection resistance, structured outputs, human approval for remediation, evidence citations and uncertainty labels. Never let AI execute shell commands or network changes without authorization.

## Security requirements
- Strong isolation of tenant data at API, DB and job boundaries; automated cross-tenant tests.
- RBAC, hashed passwords, session/token hygiene, CSRF/CORS protections, TLS, secret management via env or secret store (never committed), audit logs, least privilege.
- Safe discovery: explicit allowed CIDRs, rate limits, dry run, deny-list and no public scanning by default.
- Input validation, dependency pinning, SAST/dependency scanning, secure default Compose, backups and tested restores, documented threat model.
- All destructive, external, privileged, or billable operations require human confirmation. Never commit production credentials or actual customer data.

## UX/UI
Professional, fast, accessible and consistent visual system; light/dark mode, responsive phone/tablet/desktop. Primary views: overview KPIs, sites, inventory, topology, monitoring, alerts, findings, incidents, AI Copilot, reports, integrations, settings. Clear onboarding, meaningful empty states, search/filter, action feedback, localized strings (Uzbek/English, Russian later). No fake metrics presented as real.

## Six-month implementation plan (12 two-week sprints)
Month 1 / sprints 1–2: repo, Compose, CI, auth, org/site, RBAC, audit logs, design system, onboarding.
Month 2 / sprints 3–4: secure collector, inventory, ICMP/SNMPv3 discovery, basic interactive topology.
Month 3 / sprints 5–6: monitoring, alert rules, notifications, reports, backup/restore; beta with 2–3 authorized pilots.
Month 4 / sprints 7–8: AI Gateway and alert explanations, PDF report, licensing/payment workflow design, pilot feedback; aim for first paid pilot.
Month 5 / sprints 9–10: multi-site, SNMP metrics, asset history, scheduled reports, security/performance hardening.
Month 6 / sprints 11–12: installer, upgrades/rollback, support and billing workflow, security review, customer case study, stable release.
Out of scope for initial MVP: full SIEM replacement, EDR, advanced SOAR, massive CCTV video analytics, Kubernetes HA.

## Go-to-market and finances
Customer focus: organizations with ~10–100 endpoints/network devices and limited monitoring staff. Discovery interviews in month 1, demos month 2, 2–3 pilots month 3, paid conversion from month 4. Illustrative pricing hypotheses only: Community free; Starter Managed 350,000 UZS/month; Business Managed 850,000 UZS/month; Enterprise custom. Validate with customers; include setup/support, taxes and customer-specific infrastructure in unit economics. Revenue targets are goals, not guarantees.
Monthly 1.5m UZS CAP: VPS+backup 300k, runtime AI API 200k, coding assistant 200k, optional hourly GPU tests 150k, domain/other 100k, customer outreach 250k, reserve 300k. Spend nothing unless needed; price and FX subject to change. Keep GPU off by default and reserve cash. MVP first, pilot second, infrastructure scale third.

## Acceptance and delivery rules
For each sprint produce working code, automated tests, README, migration and reproducible run instructions; issue/PR with screenshots or evidence. Prefer thin vertical slices. Use feature branches and draft PRs, never push unreviewed changes to main. Do not claim tests ran unless actually executed. If unavailable environment, state limitations and add CI verification. No external deployment, purchases or production scanning without explicit approval.

## Owner expansion (2026-12-06)
Requested by the owner; delivered one stacked draft PR per step, in this order:
1. **Russian** as a third UI language (uz / ru / en) across every page, test and document title.
2. **Platform administrator mode**: a platform-operator role, separate from organization admins, that creates
   organizations and accounts (one-time initial password, changed at first sign-in), sets role and
   experience mode, and assigns systems, assets and web targets to an organization. Every action is audited.
3. **Blue Team / Red Team workspaces** and two AI roles.
   - Blue AI explains alerts, drafts hardening and incident steps, and helps the administrator.
   - Red AI maps the attack surface, summarises reconnaissance and proposes vulnerability hypotheses.
   - Both are advisory. Red works only on targets inside an approved Scope Manager authorization and never
     exploits, attacks credentials, persists, evades or moves laterally.
4. **Web application security testing** for registered web systems.
   - A target must be covered by an approved (four-eyes) authorization.
   - Checks are non-destructive: TLS, security headers, cookie flags, CORS, exposed well-known files,
     version disclosure, security.txt.
   - Checks are rate limited, guarded against SSRF and private-address rebinding, and write their findings
     into the vulnerability register.
5. **Model training (Expert mode)**: curate datasets from the knowledge base, define local Ollama model
   variants and evaluations. Runs locally; no GPU or cloud is bought or rented without approval.
6. Finish every panel still marked *planned*, one by one.
7. **Security review and authorized self-pentest** of Nazar in the lab stack.
   - Covers authentication, tenant isolation, CSRF, SSRF, injection, rate limits and container hardening.
   - Ends with a findings report, fixes and regression tests.
8. **Telegram bot** with easy / professional / expert answer modes.
   - The token is read from `.env` only.
   - Accounts are linked with a one-time code.
   - The bot is read-only and sends alerts; any change needs confirmation in the web app.
