# AI red-team planner

`/<locale>/redteam-ai` (Red Team → Test). An AI-assisted, **scope-gated** penetration-test *plan*: ordered phases
mapped to OSI layers and MITRE ATT&CK, concrete steps for a **human** to run, the evidence to capture, and
**benign** test artifacts — for hosts, networks, web apps, phones, IoT, AI systems and firewalls.

## The safety boundary (non-negotiable)

Nazar **never runs a step, never scans, and never generates working exploit or malware code**. The request to
"write malware and test it on the phones" is refused by construction: the mobile plan tests device hardening and
uses the harmless, industry-standard **EICAR** anti-malware test string to prove an anti-malware control reacts —
no real payload is ever produced. A tool that writes and launches real malware is itself the attack; Nazar plans
the test and proves defences with safe artifacts, and a human operator runs it under written authorization.

The structured plan is a **curated, deterministic playbook** — it does not come from the model, so it is always
correct and safe and is unit-tested. A local language model (via the existing gateway, so **no billable external
call**) is asked only for a short prose summary that prioritises the work; its output is sanitised (code fences
stripped, length capped) and never enters the structured steps. With no real model configured the curated plan
stands on its own, labelled "AI model not used".

## Scope gating

Generating a plan is admin-only and optionally linked to an approved **scope authorization** (Scope Manager).
A plan whose target is not covered by an approved scope is still produced and stored, but flagged
`within_scope = false` with a "do not execute until authorized" banner — upholding "no testing without approved
scope".

## API & storage

`POST /redteam-ai` (Admin: target_name, target_kind, optional scope_ref), `GET /redteam-ai`, `GET /redteam-ai/{id}`.
Plans are stored (migration 033, `pentest_plans`) so the work can be proven and printed/exported as evidence; the
EICAR string is split in source so this repository is not itself flagged by a scanner. Code:
`apps/api/sentinel_api/redteam_ai.py`, tests `apps/api/tests/test_redteam_ai.py` and the browser test in
`apps/web/scripts/secops-browser.mjs`.
