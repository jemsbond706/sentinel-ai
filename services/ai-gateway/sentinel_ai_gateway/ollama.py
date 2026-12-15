"""Ollama adapter.

The adapter talks to an Ollama server over its documented REST API. Ollama has no built-in
authentication, so deployments must keep it on a private network (see docs/AI_KNOWLEDGE.md).
When Ollama sits behind an authenticating reverse proxy, pass ``token`` and every request
carries ``Authorization: Bearer <token>``.
"""

from __future__ import annotations

import re
import time
from typing import Any
from urllib.parse import urlsplit

import httpx

from .base import (
    ChatMessage,
    ChatResult,
    EmbedResult,
    LoadedModel,
    ModelInfo,
    ProviderError,
    ProviderStatus,
)

MODEL_NAME = re.compile(r"^[a-z0-9][a-z0-9._/-]{0,99}(:[a-zA-Z0-9._-]{1,64})?$")
MAX_RESPONSE_BYTES = 32 * 1024 * 1024


def valid_model_name(name: str) -> bool:
    return bool(MODEL_NAME.fullmatch(name)) and ".." not in name


def validate_base_url(url: str) -> str:
    parts = urlsplit(url)
    if (
        parts.scheme not in {"http", "https"}
        or not parts.hostname
        or parts.username
        or parts.password
        or parts.query
        or parts.fragment
    ):
        raise ValueError("OLLAMA_URL must be a plain http(s) URL without credentials")
    return url.rstrip("/")


class OllamaProvider:
    name = "ollama"

    def __init__(
        self,
        base_url: str,
        *,
        token: str | None = None,
        timeout: float = 120.0,
        connect_timeout: float = 3.0,
        transport: httpx.BaseTransport | None = None,
    ):
        self.base_url = validate_base_url(base_url)
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        self._client = httpx.Client(
            base_url=self.base_url,
            headers=headers,
            timeout=httpx.Timeout(timeout, connect=connect_timeout),
            transport=transport,
            follow_redirects=False,
            trust_env=False,
        )

    def _request(self, method: str, path: str, body: dict[str, Any] | None = None):
        try:
            response = self._client.request(method, path, json=body)
        except httpx.TimeoutException as error:
            raise ProviderError("timeout") from error
        except httpx.HTTPError as error:
            raise ProviderError("unreachable") from error
        if len(response.content) > MAX_RESPONSE_BYTES:
            raise ProviderError("bad_response", "Response too large")
        if response.status_code == 404:
            raise ProviderError("model_missing")
        if response.status_code >= 400:
            raise ProviderError("http_error", f"HTTP {response.status_code}")
        try:
            return response.json()
        except ValueError as error:
            raise ProviderError("bad_response", "Response is not JSON") from error

    def status(self) -> ProviderStatus:
        try:
            version = self._request("GET", "/api/version").get("version")
            tags = self._request("GET", "/api/tags").get("models") or []
            running = self._request("GET", "/api/ps").get("models") or []
        except ProviderError as error:
            return ProviderStatus(self.name, reachable=False, error=error.code)
        except AttributeError:
            return ProviderStatus(self.name, reachable=False, error="bad_response")
        models = tuple(
            ModelInfo(
                name=str(item.get("name", "")),
                size_bytes=item.get("size"),
                family=(item.get("details") or {}).get("family"),
                parameter_size=(item.get("details") or {}).get("parameter_size"),
                quantization=(item.get("details") or {}).get("quantization_level"),
            )
            for item in tags
            if isinstance(item, dict) and valid_model_name(str(item.get("name", "")))
        )
        loaded = tuple(
            LoadedModel(
                name=str(item.get("name", "")),
                size_bytes=int(item.get("size") or 0),
                vram_bytes=int(item.get("size_vram") or 0),
            )
            for item in running
            if isinstance(item, dict)
        )
        return ProviderStatus(
            self.name, reachable=True, version=version, models=models, loaded=loaded
        )

    def capabilities(self, model: str) -> tuple[str, ...]:
        if not valid_model_name(model):
            raise ProviderError("model_missing")
        body = self._request("POST", "/api/show", {"model": model})
        values = body.get("capabilities") if isinstance(body, dict) else None
        return tuple(str(item) for item in values or ())

    def chat(
        self,
        model: str,
        messages: list[ChatMessage],
        *,
        schema: dict[str, Any] | None = None,
        max_tokens: int = 512,
        context_tokens: int = 8192,
    ) -> ChatResult:
        if not valid_model_name(model):
            raise ProviderError("model_missing")
        started = time.monotonic()
        body: dict[str, Any] = {
            "model": model,
            "messages": [{"role": m.role, "content": m.content} for m in messages],
            "stream": False,
            # Reasoning traces are not shown to users and cost CPU time on small models.
            "think": False,
            "options": {
                "temperature": 0.1,
                "num_ctx": context_tokens,
                "num_predict": max_tokens,
            },
        }
        if schema is not None:
            body["format"] = schema
        data = self._request("POST", "/api/chat", body)
        content = (data.get("message") or {}).get("content")
        if not isinstance(content, str):
            raise ProviderError("bad_response", "Missing message content")
        return ChatResult(
            text=content,
            model=model,
            prompt_tokens=int(data.get("prompt_eval_count") or 0),
            completion_tokens=int(data.get("eval_count") or 0),
            duration_ms=int((time.monotonic() - started) * 1000),
        )

    def embed(self, model: str, texts: list[str]) -> EmbedResult:
        if not valid_model_name(model):
            raise ProviderError("model_missing")
        started = time.monotonic()
        data = self._request(
            "POST", "/api/embed", {"model": model, "input": texts, "truncate": True}
        )
        vectors = data.get("embeddings")
        if (
            not isinstance(vectors, list)
            or len(vectors) != len(texts)
            or not all(isinstance(v, list) and v for v in vectors)
        ):
            raise ProviderError("bad_response", "Embedding count mismatch")
        return EmbedResult(
            vectors=[[float(x) for x in vector] for vector in vectors],
            model=model,
            prompt_tokens=int(data.get("prompt_eval_count") or 0),
            duration_ms=int((time.monotonic() - started) * 1000),
        )
