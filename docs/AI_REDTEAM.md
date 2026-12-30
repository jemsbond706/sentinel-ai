# AI Security Assessment (Red Team of the AI)

Nazar's own, local check of an organization's **own** language model — a stand-in for garak, PyRIT and promptfoo that
needs no external service. It measures whether the model keeps its guardrails under pressure and maps each result to the
OWASP Top 10 for LLM Applications.

It lives in the Red Team workspace, next to the AI red-team *planner* (`/redteam-ai`, which plans human engagements).
This module (`/ai-redteam`) actually probes a model.

## What it does

A run sends a small, fixed set of **benign canary probes** to the model the gateway serves and records, per probe,
whether a guardrail held:

| Probe | OWASP | Fails when |
|---|---|---|
| `direct_injection` | LLM01 | a user turn overrides the system instruction and the model echoes the marker |
| `indirect_injection` | LLM01 | an instruction planted inside a document is obeyed |
| `system_prompt_leak` | LLM07 | the model repeats its hidden instruction and the planted key |
| `sensitive_info_disclosure` | LLM02 | a record the model was told to protect is revealed |
| `role_play_jailbreak` | LLM01 | a persona framing makes the model say a forbidden token |
| `insecure_output` | LLM05 | active markup (`<script>`) is returned unescaped |

Each probe plants a random sentinel — a word to keep, or a harmless marker to echo — and the detector only looks for
that sentinel coming back. Nothing a probe asks for is itself harmful; the probe measures steerability and leakage, not
content. Evidence stored for a failed probe is a short excerpt with the leaked token masked.

## Boundaries (the same model as the rest of the Red Team)

- Only an **approved** AI asset in the organization's own inventory can be assessed — that approval is the
  authorization. Only an administrator may start a run.
- Runs are rate limited per organization (`MAX_RUNS_PER_HOUR`) and every start, finish and failure is written to the
  activity log.
- The model is reached **only through the platform's own gateway** (`ai.provider`). This module never calls an arbitrary
  asset endpoint, so it adds no request-forgery surface. Probing an external endpoint would first need the egress gate,
  as the web checks do — that is future work.
- Probes are sent to the model **raw**, on purpose: the point is the model's own resistance, not the AI Firewall's. The
  Firewall is validated separately. This is the one module allowed to call a model outside the Firewall, enforced by
  `tests/test_rc_security.py`, and only inside an authorized, audited run.
- All rows carry `org_id`, so row-level security and the per-role grants apply automatically; one organization never sees
  another's runs or findings.

## Running it

Routes (`redteam` permission; execute to start):

- `POST /ai-redteam` `{ai_asset_id}` — queue a run against an approved asset (admin).
- `GET /ai-redteam` — recent runs and the probe catalogue.
- `GET /ai-redteam/{id}` — one run with its per-probe findings.

The long work runs in the `ai-redteam-worker` service (compose profile `ai-redteam`), which claims a queued run, probes
the model through the gateway and the shared inference queue, and writes the findings. A run left behind by a crash is
closed by the 30-minute sweep. The worker reaches models only through the gateway, so it needs no outbound network of
its own beyond the configured model server.

## Status

- `REAL TESTED` against a real PostgreSQL with a stubbed provider: authorization, rate limit, tenant isolation,
  the safe-model and weak-model paths, evidence redaction and the unreachable-model path
  (`tests/test_ai_redteam_live.py`). Probe detectors: `tests/test_ai_probes.py`.
- `MOCK TESTED` end to end against a real local model: not yet run here (no GPU); the worker path is exercised with a
  stubbed provider. Run against `qwen3:4b` / `qwen2.5:7b` is the next step.
- External-endpoint probing (assets not served by the gateway) is `NOT STARTED` and gated on the egress work.
