# Holat

**2026-12-27, Release Candidate 1** (`release/nazar-rc1`, draft PR [#89](https://github.com/jemsbond706/sentinel-ai/pull/89)). Holatlar: `RELEASE_READINESS.md`, testlar: `QA_TEST_RESULTS.md`, qolgani: `REMAINING_ISSUES.md`. Quyidagisi dastlabki bosqich yozuvi.

## Implementation status (Sprint 4)

Baseline GitHub main at `020ede14838ed27b35066a37b3779b8d78e927b3` includes Sprint 4.

| Area | Status |
| --- | --- |
| Foundation | FastAPI, Next.js, PostgreSQL, Redis, local account CLI, Redis-backed sessions, bilingual dashboard and GitHub Actions |
| Network Operations | Organization-scoped inventory, topology, synthetic discovery and monitoring, alert lifecycle and opt-in socket-free mock collector |
| AI | Offline mock gateway and provider interfaces |
| Full product roadmap | Remaining modules, modes, editions, production integrations, Ollama, RAG and GPU routing are planned |

The initial scaffold remains in [PR #1](https://github.com/jemsbondd/sentinel-ai/pull/1). It contains a separate mock generation endpoint and UI from the current monorepo. The current project retains its own gateway interface and mock implementation. Bringing the original demo endpoint forward would require a separately reviewed port.
