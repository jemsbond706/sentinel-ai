# Nazar V4: intelligence, authorized assessment and AI protection (design)

Status: **design document**. Only the AI Gateway, Knowledge Center and RAG are implemented; see
[AI_KNOWLEDGE.md](AI_KNOWLEDGE.md) and [CAPABILITY_MATRIX.md](CAPABILITY_MATRIX.md). This document
extends [ARCHITECTURE_V3.md](ARCHITECTURE_V3.md) and keeps its principles: modular monolith, isolated
workers, a policy engine that decides independently of any model, and `org_id` on every row.

Nothing here permits unrestricted exploitation, credential attacks, persistence, evasion or automatic
lateral movement. Connected networks are **not** authorized targets by being connected.

## 1. Authorized Pentest Center

### 1.1 Lifecycle and gates

| # | Stage | Output | Gate to the next stage |
|---|---|---|---|
| 1 | Ownership and authorization | `authorization` record: owner, signer, legal basis, evidence file hash, validity window | Ownership verified (DNS TXT, HTTP file token, or admin attestation for private ranges) **and** signed |
| 2 | Scope | Explicit hosts, CIDRs, URLs and repositories; exclusions; time window; maximum rate | Scope ⊆ authorization; no public range without DNS/HTTP proof |
| 3 | Plan | Selected checks and tool profiles, all non-destructive by default | Human approval by an `assessment_approver` |
| 4 | Approved discovery | Hosts and services found inside scope | Results outside scope are discarded and audited |
| 5 | Configuration assessment | testssl.sh, Lynis, CIS-style checks | — |
| 6 | Vulnerability assessment | Greenbone, Nuclei (safe templates), ZAP baseline, Trivy | Intrusive templates need a separate approval per run |
| 7 | Normalization | `finding` rows in one schema (below) | — |
| 8 | Correlation | Deduplication across tools and runs; evidence links | — |
| 9 | Risk | CVSS base and environmental score, asset criticality, exposure; deterministic formula | — |
| 10 | Remediation | Recommendations; AI drafts are labelled and need review | — |
| 11 | Retest | Re-run only the affected checks, within a still-valid authorization | Authorization still valid |
| 12 | Report | Executive and technical PDF/Markdown with evidence appendix | Reviewer sign-off |

### 1.2 Data model (sketch)

```
authorization(org_id, id, owner, signer, evidence_sha256, valid_from, valid_to, status)
scope(org_id, id, authorization_id, targets jsonb, exclusions jsonb, window tstzrange, max_rps)
assessment(org_id, id, scope_id, plan jsonb, approved_by, state)   -- draft→approved→running→done|cancelled
run(org_id, id, assessment_id, adapter, profile, started_at, ended_at, exit, artefact_sha256)
finding(org_id, id, fingerprint, title, severity, cvss, cwe, cve[], asset_ref, evidence_ref,
        first_seen, last_seen, status, source_runs[])   -- fingerprint = stable hash for dedup
```

### 1.3 Tool adapter contract

```
ToolAdapter {
  name, version, image_digest,                     # pinned container image
  categories: [network|web|api|os|db|firewall|container|k8s|code|ai],
  intrusive: bool, profiles: {name: args_template},  # args built from typed fields, never free text
  build_command(scope, profile) -> argv              # validated: every target ∈ scope
  parse(artefact) -> Iterator[Finding]               # pure function, fixture-tested
  limits: {cpu, memory, wall_seconds, max_rps, concurrency}
}
```

Initial adapters: Nmap (`-sT`/`-sV`, no NSE scripts outside a vetted allowlist), Greenbone (GMP API),
OWASP ZAP (baseline and API scan; active scan is intrusive), Nuclei (tag allowlist, no `intrusive` or
`dos` tags by default), testssl.sh, Lynis (needs an agent on the host), Trivy, Semgrep, Gitleaks
(findings redacted), Garak and PyRIT (only against AI endpoints in scope).

### 1.4 Isolated assessment workers

- A separate `assessment-worker` service. It leases jobs from PostgreSQL (`FOR UPDATE SKIP LOCKED`) and
  runs each tool in a short-lived container: read-only root, no capabilities except what the tool needs
  (`NET_RAW` only for Nmap SYN profiles, off by default), seccomp default, memory and CPU limits, and no
  Docker socket.
- Egress goes through a per-run network whose firewall rules allow only the scope's targets
  (nftables generated from the scope). DNS is resolved by the worker and pinned, to prevent rebinding.
- Time window, rate and concurrency are enforced by the worker. Cancellation sends SIGTERM to the
  container, then SIGKILL. Every start, stop and out-of-scope drop is written to the audit log.
- Raw artefacts are stored hashed and encrypted per organization, and kept for a configurable time.

## 2. AI Security Shield

A policy-enforcing proxy and inventory for AI applications the organization connects.

| Capability | Mechanism (deterministic first) |
|---|---|
| AI asset, model and endpoint inventory | Registered manually or via integrations; owner, data classes, provider, exposure |
| Input/output validation | Schemas, length limits, allowed MIME types, encoding normalization |
| Sensitive data / DLP | Regex and checksum detectors (cards, IBAN, national IDs, keys), entropy checks, org dictionaries; block, redact or alert per policy |
| Prompt injection risk | The `rag.py` pattern set, extended; optional classifier models as a second signal, never the only one |
| Tool permission enforcement | Allowlist of tools per AI app × role × data class; argument schemas; human approval above a risk level |
| RAG poisoning detection | Ingest screening, source provenance, embedding outlier detection, diff on re-ingest |
| Agent and API monitoring | Per-call audit (hashes, not raw prompts, unless the org opts in), rate anomalies, cost |
| Model assessment | Garak and PyRIT runs from the Security Lab, mapped to OWASP LLM Top 10 and MITRE ATLAS |
| Incidents and reporting | Shield events feed the incident module; NIST AI RMF function mapping in reports |

The Shield never claims complete prevention. Every decision records which deterministic rule fired.
Model judgments are advisory signals only.

## 3. Continuous Learning Center

- **Sources**: an administrator registers approved sources (URL, feed or vendor portal), with expected
  publisher, signature or checksum method, and schedule.
- **Updates**: a worker fetches on schedule, verifies integrity (signature, hash or TLS pinning where
  available), records provenance, and creates a *candidate* knowledge version. Nothing goes live
  automatically.
- **Evaluation**: each candidate runs the organization's evaluation set (question, expected sources,
  forbidden content). Metrics: retrieval recall@k, citation precision, insufficient-evidence accuracy,
  injection withholding rate. Regressions block promotion.
- **Promotion and rollback**: an administrator approves a version, and the previous version is kept for
  one-click rollback. Human feedback (helpful, wrong, missing source) is stored per answer and feeds the
  evaluation sets.
- **Never**: autonomous changes to source code, security policies, permissions or model weights.
  Fine-tuning is a separate future capability with its own approval process.

## 4. Security Lab

A separate Compose project and network (`lab`), with no route to production networks or the main
`data` network. It contains intentionally vulnerable apps (pinned images such as OWASP Juice Shop,
DVWA, and synthetic hosts), datasets, and AI evaluation scenarios. An adapter can run against
production scopes only after its **lab verification record** exists: parser fixtures pass, rate limits
are observed, and no out-of-scope traffic is seen in a packet capture. Even then, the production run
also needs the normal authorization.

## 5. Agent architecture

One orchestrator over the existing gateway. Agents are profiles: system prompt, allowed typed tools and
output schema. The profiles are Network Analyst, System Administrator Assistant, SOC Analyst, Pentest
Assessment Analyst, Vulnerability Analyst, AI Security Analyst, Knowledge Research Assistant, DevSecOps
Analyst, Incident Response Assistant and Report Generator.

```
Tool { name, json_schema, risk: read|propose|change, required_permission, handler }
```

- Handlers query the API's own services with the caller's membership; there is no shell, raw socket or
  credential tool.
- `risk=change` produces a *proposal* that enters the V3 policy engine and human approval. The agent
  cannot execute it.
- Tool results and retrieved text are untrusted, and they are wrapped and screened exactly like
  Knowledge Center sources.

## 6. Delivery order (proposed)

1. **This increment**: gateway, knowledge, RAG, Model Manager.
2. Knowledge formats (DOCX, EPUB, HTML, Markdown, CSV, JSON), versioning, PostgreSQL row-level security,
   dedicated embedding worker, HNSW index per model.
3. Scope Manager and authorization records (no tools yet), with audit.
4. Security Lab Compose project and the first adapters (testssl.sh, Trivy, Semgrep, Gitleaks: low risk,
   no network sweep). Fixture-tested parsers and the finding schema.
5. Assessment worker isolation, then Nmap, Nuclei and ZAP baseline, lab-verified first.
6. AI Security Shield inventory and DLP policies, then the proxy.
7. Continuous Learning sources, evaluation sets, promotion and rollback.
8. Agents with read-only tools, then proposals through the policy engine.

Each step needs owner approval of scope, as AGENTS.md requires.
