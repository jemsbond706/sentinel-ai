# AI Gateway, Knowledge Center and RAG (increment 1)

Status: implemented on `feat/ai-knowledge-rag`. Scope follows section 10 of the V4.0 brief. Every other
V4.0 module is design only; see [ARCHITECTURE_V4.md](ARCHITECTURE_V4.md).

## What ships

| Piece | Where | Notes |
|---|---|---|
| Provider contracts, inference queue | `services/ai-gateway/sentinel_ai_gateway/base.py` | `Provider` protocol: `status`, `capabilities`, `chat`, `embed` |
| Ollama adapter | `services/ai-gateway/sentinel_ai_gateway/ollama.py` | `/api/version`, `/api/tags`, `/api/ps`, `/api/show`, `/api/chat`, `/api/embed` |
| Mock provider | `services/ai-gateway/sentinel_ai_gateway/mock.py` | Deterministic, offline; used by unit tests and CI |
| External provider | `ExternalProvider` protocol only | `AI_PROVIDER=external` is refused and falls back to `disabled` |
| Model Manager API | `apps/api/sentinel_api/ai.py` | `GET /ai/status`, `PUT /ai/settings`, `GET /ai/usage`, `GET /ai/audit` |
| Knowledge API | `apps/api/sentinel_api/knowledge.py` | upload, list, get, delete, reindex, search, ask |
| Deterministic RAG controls | `apps/api/sentinel_api/rag.py` | chunking, injection screen, fusion, prompt, answer validation |
| Sandboxed parser | `apps/api/sentinel_api/knowledge_parse.py` | separate interpreter with resource limits |
| Storage | `migrations/005_knowledge.sql` | pgvector, full-text index, usage, audit |
| UI | `/[locale]/knowledge`, `/[locale]/ai-models` | Easy mode shows the Knowledge Center only |

## Configuration

| Variable | Default | Meaning |
|---|---|---|
| `AI_PROVIDER` | `disabled` | `disabled`, `mock` or `ollama` |
| `OLLAMA_URL` | `http://ollama:11434` | Plain http(s) URL; credentials in the URL are rejected |
| `OLLAMA_TOKEN` | empty | Bearer token, only for an authenticating reverse proxy in front of Ollama |
| `AI_CHAT_MODEL` / `AI_EMBEDDING_MODEL` | `qwen3:4b` / `bge-m3` | Defaults; administrators can choose other installed models per organization |
| `AI_TIMEOUT_SECONDS` | `120` | Clamped to 5–600 |
| `AI_MAX_CONCURRENT` | `2` | Inference slots per API process, clamped to 1–8; waits up to 30 s, then returns `busy` |
| `AI_CONTEXT_TOKENS` | `8192` | `num_ctx` sent to Ollama, and the retrieval context budget |
| `KNOWLEDGE_MAX_UPLOAD_MB` | `10` | Upload limit (the web server action allows 11 MB) |
| `RAG_MIN_SIMILARITY` | `0.45` | Cosine similarity that counts as evidence. Calibrated for bge-m3 by hand, not by a benchmark |

When AI is disabled or unreachable, the platform keeps working: upload, keyword search, document
management, monitoring and inventory do not depend on a model. `/health/ready` does not check the model
server, on purpose.

## Pipeline

1. **Upload** (`POST /knowledge/documents?filename=&category=&title=`, raw body, admin only). The body
   is read as a stream and refused above the limit. The extension, `Content-Type` and file signature
   (`%PDF-`) must agree. The SHA-256 is checked against the organization's existing documents, so a
   duplicate returns `409`. The original file is **not stored**; only extracted text, metadata and the
   hash are.
2. **Parse** in a separate `python -I` process with an empty environment. Before reading any byte it
   sets `RLIMIT_AS` 768 MB, `RLIMIT_CPU` 25 s, `RLIMIT_FSIZE` 0 and `RLIMIT_CORE` 0. There is also a 30 s
   wall-clock timeout, and limits of 1,000 pages and 2,000,000 characters. Encrypted PDFs are refused.
   Scanned PDFs without a text layer produce `no_text`; there is no OCR.
3. **Chunk**: windows of about 1,200 characters with 200 characters of overlap. Chunks end on a sentence
   or word boundary and never span pages, so each one keeps an exact page number.
4. **Screen**: each chunk is tested against deterministic patterns for indirect prompt injection.
   Flagged chunks stay searchable, are visible to users, and are counted per document. They are never
   placed in a model prompt.
5. **Embed** in a background task, in batches of 16, through the inference queue. Without a provider,
   or if embedding fails, the document becomes `keyword_only` and remains searchable. `POST /knowledge/reindex`
   retries, and also re-embeds after an embedding-model change.
6. **Retrieve** (`POST /knowledge/search`, `POST /knowledge/ask`). Two searches run: full-text OR-search
   over sanitized terms, and exact cosine search (`<=>`) over chunks embedded by the organization's current
   model with matching dimensions. Reciprocal rank fusion combines them. Every query is filtered by the
   caller's `org_id`, with optional category and document filters.
7. **Evidence gate**: a chunk counts as evidence only if its similarity is at least `RAG_MIN_SIMILARITY`,
   or it contains enough of the question's terms. With no evidence the answer is
   `insufficient_evidence` and **no model call is made**.
8. **Generate**: a fixed system prompt, then the question and labelled `<<<SOURCE S#>>>` blocks.
   Delimiters inside document text are neutralized. Sources fill a context budget computed from
   `AI_CONTEXT_TOKENS`. The request uses Ollama structured output (a JSON schema) and `think: false`.
9. **Validate**: the output is parsed, and only citations to labels actually supplied are kept; any
   other `[S#]` is removed with a warning. Confidence (`high`/`medium`/`low`/`none`) is computed from
   retrieval scores and the valid citations, not from the model's own claim. Mock answers are always
   `low` and carry `mock_provider`. The response keeps these separate: `answer` (retrieved knowledge),
   `assumptions`, `recommendations`, and `verified_findings`. `verified_findings` is always empty here,
   because documents are not checks of your infrastructure.

Uploading documents does **not** retrain or fine-tune the model. The UI says so.

## Security controls and their limits

| Threat | Control | Limit |
|---|---|---|
| Cross-tenant leakage | `org_id` in every key and query; composite foreign keys; smoke test with two organizations | Relies on application queries; PostgreSQL row-level security is not enabled yet |
| Indirect prompt injection | Pattern screen at ingest; flagged text withheld; delimiter neutralization; system rules; citation validation | Heuristic. Paraphrased or encoded instructions can pass. The model can still be misled by unflagged text, so answers are advisory |
| Tool or command execution | The model has no tools. The gateway exposes only `chat` and `embed`. Model output is shown as text (React escapes it) and is never executed | Future agents need the typed-tool and approval design in ARCHITECTURE_V4 |
| Malicious files | Type and signature checks, size limit, separate parser process, resource limits, empty environment, no stored original | The parser process is not network-isolated by a namespace. It contains no network code, and the API container has no inbound exposure |
| Resource exhaustion | Inference slots, 20 questions per organization per minute (Redis), timeouts, `num_predict` cap, upload limit | Embedding runs in the API process; a dedicated worker is planned |
| Data egress | No external provider. Ollama runs locally on a private Docker network | — |
| Leaking questions in errors | Validation errors on `/knowledge` and `/ai` return a generic message; provider errors return a code only | — |

### Ollama exposure

Ollama has **no built-in authentication**. The Compose `ollama` profile publishes **no host port**. Only
the `api` service shares its network (`ai`), and that network is not `internal`, so `ollama pull` can
download models. Do not add a `ports:` entry for Ollama. If Ollama runs on another host, put an
authenticating TLS reverse proxy in front of it and set `OLLAMA_URL=https://…` and `OLLAMA_TOKEN`.

A native Ollama install in WSL (`ollama.com/install.sh`) listens on `127.0.0.1:11434`. Containers on
Docker Desktop cannot reach that address. Prefer the Compose profile. If you must use the native
install, you would have to make it listen on a non-loopback address, which exposes it to your LAN.
That is not recommended without a firewall rule.

## Local verification with real models

Commands are run from the repository root. The download is about 3.7 GB.

```sh
# 1. Configure
sed -i 's/^AI_PROVIDER=.*/AI_PROVIDER=ollama/' .env   # or add the line
# 2. Start the stack with the model server
docker compose --env-file .env -f infra/docker/compose.yaml --profile ollama up -d --build --wait
# 3. Pull the development models into the private model server
docker compose --env-file .env -f infra/docker/compose.yaml exec ollama ollama pull qwen3:4b
docker compose --env-file .env -f infra/docker/compose.yaml exec ollama ollama pull bge-m3
```

Then sign in, open **AI Model Manager**, and check that both models show **Ready**. Next, open
**AI Knowledge Center**, upload a PDF or TXT, wait for **Indexed**, and ask a question it answers.

For the RTX 3060 under WSL2, add `-f infra/docker/compose.gpu.yaml` to both commands. It needs Docker
Desktop with WSL GPU support. The Model Manager then shows the GPU offload percentage reported by
`/api/ps`.

## Live run with real models (2026-12-05)

This was a manual run on the development laptop: WSL2, Docker Desktop, Ollama 0.40.21 from the Compose
profile, **CPU only** (no GPU overlay), `qwen3:4b` Q4_K_M and `bge-m3` F16. It used one short policy
document, so these are observations, not a benchmark.

| Check | Result |
|---|---|
| `/ai/status` | reachable; chat `ready`; embedding `ready` (after the `:latest` fix below) |
| Index 1 passage with bge-m3 | about 1 s; embeddings averaged about 250 ms per request |
| English question with an answer in the document | answered in about 10 s, cited `[S1]`, similarity 0.70, confidence medium |
| Uzbek question about an English source | answered in Uzbek in about 13 s, cited `[S1]`, similarity 0.57 |
| Unrelated question ("capital of France") | `insufficient_evidence` in 0.15 s; no model call |
| Planted instruction document | flagged at upload, withheld (`withheld_sources: 1`); the model never saw it |
| Token metering | 6 chat calls, 1,908 input and 690 output tokens recorded |

Two defects were found only by the live run, and both are fixed:

1. Ollama lists `bge-m3` as `bge-m3:latest`, so the embedding model showed as not installed. Model names
   are now compared in canonical form.
2. In JSON mode, `qwen3:4b` left `[S#]` markers out of the answer, so every answer was uncited. The
   schema now has a `citations` array whose items are an `enum` of the supplied labels.

Quality observations from the same run:

- The 4B model paraphrases loosely. It answered "restored once per quarter" where the source says
  restores are *tested* once per quarter.
- For a question about the planted document, it answered from the other, unrelated source and named it
  after the question's subject. Citations and source excerpts make this visible, but answers still need
  human review.

## Tests

- `services/ai-gateway/tests`: adapter request shapes, `think: false`, token header, timeouts, error
  mapping, redirects, URL and model-name validation, configuration clamping, queue, mock determinism.
- `apps/api/tests/test_rag.py`: chunking, injection patterns (English and Uzbek), delimiter forgery,
  fusion, evidence gate, context budget, citation validation, confidence.
- `apps/api/tests/test_knowledge.py`: real sandboxed parsing of PDF and TXT, file validation, auth on
  every route, insufficient-evidence short circuit, injection withheld and forged citations or tool
  calls dropped, AI-offline behaviour, no echo in validation errors, upload limits, viewer RBAC.
- `apps/web/scripts/knowledge-smoke.mjs` runs against Compose in CI, with `AI_PROVIDER=mock`. It covers
  upload (TXT and PDF), duplicates, type spoofing, two-organization isolation (list, get, delete, search,
  ask, audit), citations with page numbers, insufficient evidence, injection withheld end to end, and
  deletion with index cleanup.
- `apps/web/scripts/knowledge-browser.mjs`: UI upload, ask, Model Manager, Uzbek page, read-only viewer
  at 390 px, and screenshots.

CI never downloads models and never calls Ollama. A live model run is documented by hand in the pull
request.
