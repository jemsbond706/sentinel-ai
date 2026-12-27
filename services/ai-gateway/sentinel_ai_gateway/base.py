"""Provider-neutral contracts shared by every AI Gateway adapter."""

from __future__ import annotations

from dataclasses import dataclass, field
from threading import BoundedSemaphore
from typing import Any, Literal, Protocol

ErrorCode = Literal[
    "disabled",
    "unreachable",
    "timeout",
    "model_missing",
    "bad_response",
    "http_error",
    "busy",
    # Refused by the AI Firewall of the organization, not by a model server.
    "blocked",
    "held",
]


class ProviderError(Exception):
    """A failure that is safe to show to users: it never carries prompt or document text."""

    def __init__(self, code: ErrorCode, detail: str = ""):
        super().__init__(code)
        self.code = code
        self.detail = detail[:200]


@dataclass(frozen=True)
class ModelInfo:
    name: str
    size_bytes: int | None = None
    family: str | None = None
    parameter_size: str | None = None
    quantization: str | None = None


@dataclass(frozen=True)
class LoadedModel:
    name: str
    size_bytes: int
    vram_bytes: int

    @property
    def gpu_share(self) -> float:
        return round(self.vram_bytes / self.size_bytes, 3) if self.size_bytes else 0.0


@dataclass(frozen=True)
class ProviderStatus:
    provider: str
    reachable: bool
    version: str | None = None
    models: tuple[ModelInfo, ...] = ()
    loaded: tuple[LoadedModel, ...] = ()
    error: ErrorCode | None = None


@dataclass(frozen=True)
class ChatResult:
    text: str
    model: str
    prompt_tokens: int = 0
    completion_tokens: int = 0
    duration_ms: int = 0


@dataclass(frozen=True)
class EmbedResult:
    vectors: list[list[float]]
    model: str
    prompt_tokens: int = 0
    duration_ms: int = 0


@dataclass(frozen=True)
class ChatMessage:
    role: Literal["system", "user", "assistant"]
    content: str


class Provider(Protocol):
    name: str

    def status(self) -> ProviderStatus: ...

    def capabilities(self, model: str) -> tuple[str, ...]: ...

    def chat(
        self,
        model: str,
        messages: list[ChatMessage],
        *,
        schema: dict[str, Any] | None = None,
        max_tokens: int = 512,
        context_tokens: int = 8192,
    ) -> ChatResult: ...

    def embed(self, model: str, texts: list[str]) -> EmbedResult: ...


class ExternalProvider(Protocol):
    """Contract for a future external API adapter.

    Implementations must enforce per-tenant opt-in, redact and minimise input before
    egress, meter cost, and never be used as a silent fallback for a local provider.
    No implementation ships in this increment.
    """


@dataclass
class InferenceQueue:
    """Bounds concurrent inference so one tenant cannot exhaust a CPU-only model server."""

    max_concurrent: int = 2
    wait_seconds: float = 30.0
    _slots: BoundedSemaphore = field(init=False, repr=False)

    def __post_init__(self) -> None:
        self._slots = BoundedSemaphore(self.max_concurrent)

    def __enter__(self) -> InferenceQueue:
        if not self._slots.acquire(timeout=self.wait_seconds):
            raise ProviderError("busy", "All inference slots are in use")
        return self

    def __exit__(self, *_: object) -> None:
        self._slots.release()
