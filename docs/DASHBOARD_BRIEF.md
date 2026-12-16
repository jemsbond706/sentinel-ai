# AI situation brief

The home dashboard opens with a **situation brief**: the whole security posture in a few plain
sentences, with the single next step — so an owner or manager understands the state at a glance,
without reading charts.

## Two layers

1. **Deterministic brief (always on).** Built instantly from figures Nazar already computes
   (`GET /dashboard/security`): a posture (good / attention / critical), a headline, two to four
   plain highlights, and the most important next action. Every number is real; nothing is
   estimated. It renders with the page, in Uzbek, English or Russian, and is the quality floor.

2. **AI rewrite (optional).** "Rewrite with AI" (`POST /dashboard/brief`) asks the connected local
   model to phrase those same facts in natural language in the chosen language. The model may only
   restate the facts it is given — it cannot introduce a number, a threat or a recommendation that
   is not in them, and the posture is always the one computed from data, never the model's. Output
   is sanitised (no code or markdown) and cached per (organization, language) so the page stays
   instant; a person refreshes on demand. With no real model connected, the deterministic brief
   stands on its own, labelled "Computed automatically".

## Model choice matters

The rewrite is only as good as the selected chat model at the target language. Small models vary:
for Uzbek, `gemma3:4b` reads far more naturally than `qwen3:4b`. Pick the chat model in
**AI Model Manager → Model selection**. Whatever the model, the deterministic brief guarantees a
correct, readable floor.

## Where

Card: top of the home dashboard (`apps/web/app/dashboard-brief.tsx`). API and logic:
`apps/api/sentinel_api/dashboard_brief.py` (migration 034 `dashboard_briefs`), tests
`apps/api/tests/test_dashboard_brief.py`.
