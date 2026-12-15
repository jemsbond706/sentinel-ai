"""Deterministic offline provider for tests, CI and demos. It never calls a model."""

from __future__ import annotations

import hashlib
import json
import math
import re
from typing import Any

from .base import ChatMessage, ChatResult, EmbedResult, ModelInfo, ProviderStatus

MOCK_DIMENSIONS = 1024
TOKEN = re.compile(r"[\w']+", re.UNICODE)
SOURCE_LABEL = re.compile(r"(?:\[|<<<SOURCE )S(\d{1,2})\b")


def mock_embedding(text: str, dimensions: int = MOCK_DIMENSIONS) -> list[float]:
    """Hashed bag-of-words vector: identical words give overlapping vectors, so retrieval
    tests are meaningful while staying fully deterministic."""
    vector = [0.0] * dimensions
    for token in TOKEN.findall(text.lower()):
        digest = hashlib.blake2b(token.encode(), digest_size=8).digest()
        index = int.from_bytes(digest[:4], "big") % dimensions
        vector[index] += 1.0 if digest[4] & 1 else -1.0
    norm = math.sqrt(sum(value * value for value in vector))
    return [value / norm for value in vector] if norm else vector


class MockProvider:
    name = "mock"
    chat_model = "mock-chat"
    embedding_model = "mock-embed"

    def summarize(self, text: str) -> str:
        return "Mock response. No model was called."

    def status(self) -> ProviderStatus:
        return ProviderStatus(
            self.name,
            reachable=True,
            version="mock",
            models=(
                ModelInfo(self.chat_model, family="mock"),
                ModelInfo(self.embedding_model, family="mock"),
            ),
        )

    def capabilities(self, model: str) -> tuple[str, ...]:
        if model == self.embedding_model:
            return ("embedding",)
        if model == self.chat_model:
            return ("completion",)
        return ()

    def chat(
        self,
        model: str,
        messages: list[ChatMessage],
        *,
        schema: dict[str, Any] | None = None,
        max_tokens: int = 512,
        context_tokens: int = 8192,
    ) -> ChatResult:
        # Cite the first two sources offered, without echoing any document or question text.
        prompt = messages[-1].content if messages else ""
        labels = sorted({int(n) for n in SOURCE_LABEL.findall(prompt)})[:2]
        citations = " ".join(f"[S{n}]" for n in labels)
        answer = (
            f"Mock answer. No language model was called. {citations}".strip()
            if labels
            else "Mock answer. No language model was called."
        )
        text = (
            json.dumps(
                {
                    "answer": answer,
                    "citations": [f"S{n}" for n in labels],
                    "assumptions": ["Mock provider output; not a real analysis."],
                    "recommendations": [],
                }
            )
            if schema is not None
            else answer
        )
        return ChatResult(text=text, model=model, prompt_tokens=0, completion_tokens=0)

    def embed(self, model: str, texts: list[str]) -> EmbedResult:
        return EmbedResult(
            vectors=[mock_embedding(text) for text in texts], model=model
        )
