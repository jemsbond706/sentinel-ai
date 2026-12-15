# AI integration

The gateway under `services/ai-gateway` currently has an offline mock and provider interfaces. Core monitoring runs independently of model services.

- **Local inference.** Plan Ollama behind the private gateway. Evaluate quantized Qwen3 4B generation and BGE-M3 embeddings on WSL2 with the RTX 3060 Laptop GPU (6 GB VRAM). Measure memory, latency and throughput. CPU remains a deployment option.
- **Knowledge and RAG.** Plan tenant-scoped upload, indexing, retrieval and citations. Apply document access checks during retrieval and propagate deletions to chunks, embeddings and caches. Keep original documents and model weights outside Git.
- **External providers.** Require tenant opt-in, secret injection, per-tenant quotas, redaction, timeouts and audit. Keep local-only data on local providers and require approval for billable calls.
- **AI Security Shield and Automation Studio.** Validate inputs and outputs, track provenance, and require human approval for operational changes. Treat retrieved text as untrusted data.
- **Distributed inference.** Add private GPU workers behind authenticated transport. Route by policy and available capacity. Continuous Learning Center should use curated feedback and controlled evaluations.
