"""Nazar Gateway: provider-agnostic access to local and (future) external models."""

from __future__ import annotations

import os
from collections.abc import Mapping
from dataclasses import dataclass

from .base import (
    ChatMessage,
    ChatResult,
    EmbedResult,
    ExternalProvider,
    InferenceQueue,
    LoadedModel,
    ModelInfo,
    Provider,
    ProviderError,
    ProviderStatus,
)
from .mock import MockProvider, mock_embedding
from .ollama import OllamaProvider, valid_model_name

__all__ = [
    "ChatMessage",
    "ChatResult",
    "EmbedResult",
    "ExternalProvider",
    "GatewayConfig",
    "InferenceQueue",
    "LoadedModel",
    "MockProvider",
    "ModelInfo",
    "OllamaProvider",
    "Provider",
    "ProviderError",
    "ProviderStatus",
    "build_provider",
    "load_config",
    "mock_embedding",
    "valid_model_name",
]


@dataclass(frozen=True)
class GatewayConfig:
    provider: str = "disabled"
    ollama_url: str = "http://ollama:11434"
    ollama_token: str | None = None
    chat_model: str = "qwen3:4b"
    embedding_model: str = "bge-m3"
    timeout_seconds: float = 120.0
    max_concurrent: int = 2
    context_tokens: int = 8192
    max_answer_tokens: int = 768


def _bounded(value: str | None, default: float, low: float, high: float) -> float:
    try:
        number = float(value) if value else default
    except ValueError:
        return default
    return min(max(number, low), high)


def load_config(env: Mapping[str, str] = os.environ) -> GatewayConfig:
    provider = env.get("AI_PROVIDER", "disabled").strip().lower() or "disabled"
    if provider not in {"disabled", "mock", "ollama"}:
        # "external" is deliberately not accepted until opt-in, redaction and metering ship.
        provider = "disabled"
    chat = env.get("AI_CHAT_MODEL", "qwen3:4b")
    embed = env.get("AI_EMBEDDING_MODEL", "bge-m3")
    return GatewayConfig(
        provider=provider,
        ollama_url=env.get("OLLAMA_URL", "http://ollama:11434"),
        ollama_token=env.get("OLLAMA_TOKEN") or None,
        chat_model=chat if valid_model_name(chat) else "qwen3:4b",
        embedding_model=embed if valid_model_name(embed) else "bge-m3",
        timeout_seconds=_bounded(env.get("AI_TIMEOUT_SECONDS"), 120, 5, 600),
        max_concurrent=int(_bounded(env.get("AI_MAX_CONCURRENT"), 2, 1, 8)),
        context_tokens=int(_bounded(env.get("AI_CONTEXT_TOKENS"), 8192, 2048, 32768)),
        max_answer_tokens=int(_bounded(env.get("AI_MAX_ANSWER_TOKENS"), 768, 64, 4096)),
    )


def build_provider(config: GatewayConfig) -> Provider | None:
    """Return the configured provider, or None when AI is disabled."""
    if config.provider == "mock":
        return MockProvider()
    if config.provider == "ollama":
        return OllamaProvider(
            config.ollama_url,
            token=config.ollama_token,
            timeout=config.timeout_seconds,
        )
    return None
