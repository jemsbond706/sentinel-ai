# Autonomous Operations Center — staged delivery

This is a roadmap, not a claim that all agents are implemented. Preserve the four workspaces, existing organization/branch RBAC, audit, synthetic/production distinctions and the existing read-only integrations. Base: #85 (1feff21). No real device or account changes, external scanning, malware execution, external paid APIs, deployment or automatic blocking.

| Stage | Existing capability to reuse | Next acceptance criteria |
| --- | --- | --- |
| 1: Evidence supervisor | file_ai, assistant, rule-based File Intelligence | Reject insufficient model evidence; retain rules; historical UI cannot present a definitive conclusion; 3 locales |
| 2: Orchestrator and task state | autopilot, casework, existing jobs/audit | Deduplication, versioned task state, bounded retries, idempotence, pause/resume, transparent failure and audit on synthetic inputs |
| 3: SOC/NOC investigation agents | autopilot, insight, passport, monitoring, forecast | Authorized evidence IDs, fresh/stale/unknown, organization/branch boundaries, reason, impact, priority and rules fallback |
| 4: Knowledge and quality control | knowledge/RAG, assurance, Purple Lab | Expert-approved versioned knowledge, independent review, no unsupervised learning; synthetic detection regression |
| 5: Capacity, watchdog and recovery | metrics, monitoring, backup drill | Measured synthetic resource limits, safe job recovery, no fake measurements, separate real verification |
| 6: Controlled playbook and digital twin | existing casework, maintenance, topology | Dry-run only, explicit approvals, policy and audit, no live device/account/policy changes |
| 7: Release verification | CI, integration matrix, four workspaces | Combined candidate, no mandatory skips, synthetic backup/restore, verified authorized local start, remaining real verification listed |

Stage 1 is a deterministic supervisor gate, not a second LLM and not an autonomous action executor. A model that answers enough=false cannot set a definitive risk or imply a file is safe; the rules assessment remains visible. Historical records are guarded in presentation without mutating them. Static indicators never establish a completed data transfer. Tests use mock responses and inert fixtures only.
