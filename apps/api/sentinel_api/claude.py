"""Claude (Anthropic API) provider with task-based model routing.

Standard library only, so the module can be copied into other projects.

Routing (tiers):
- critical  -> Claude Opus 5.5, effort "high": critical/high incidents, investigations,
               questions while critical incidents are open.
- standard  -> Claude Sonnet 5.5, effort "medium": medium incidents, general questions.
- fast      -> Claude Haiku 5.5, effort "low": low incidents, short summaries, classification.

Budget-aware: above 80 % of the monthly budget a request drops one tier; at 100 %
external calls stop and the caller falls back to Ollama or the built-in analysis.

Privacy: callers must redact data before calling (see `Redactor`). Private IP
addresses, asset names, user names, e-mail addresses and secrets are replaced
with placeholders, and the placeholders are restored in the answer.

API facts (verified against platform.claude.com docs, 2026-12):
POST https://api.anthropic.com/v1/messages, headers x-api-key and
anthropic-version, body {model, max_tokens, system, messages, output_config.effort}.
"""

import json
import os
import re
import time
from dataclasses import dataclass, field
from ipaddress import ip_address
from typing import Literal
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

Tier = Literal["critical", "standard", "fast"]
API_VERSION = "2026-10-21"
TIERS: tuple[Tier, ...] = ("critical", "standard", "fast")


@dataclass(frozen=True)
class Price:
    """USD per million tokens: input, output, cache read, 5-minute cache write."""

    input: float
    output: float
    cache_read: float
    cache_write: float


PRICES = {
    "claude-opus-5-5": Price(4.0, 20.0, 0.20, 5.0),
    "claude-sonnet-5-5": Price(2.0, 10.0, 0.10, 2.5),
    "claude-haiku-5-5": Price(0.10, 0.50, 0.01, 0.125),
}
HAIKU_LONG = Price(0.50, 2.50, 0.05, 0.625)  # prompts over 100,000 tokens


def models() -> dict[Tier, str]:
    return {
        "critical": os.getenv("CLAUDE_MODEL_CRITICAL", "claude-opus-5-5"),
        "standard": os.getenv("CLAUDE_MODEL_STANDARD", "claude-sonnet-5-5"),
        "fast": os.getenv("CLAUDE_MODEL_FAST", "claude-haiku-5-5"),
    }


EFFORT: dict[Tier, str] = {"critical": "high", "standard": "medium", "fast": "low"}
MAX_TOKENS: dict[Tier, int] = {"critical": 12000, "standard": 6000, "fast": 2500}

COMPLEX_WORDS = re.compile(
    r"tergov|ildiz sabab|hisobot|reja|strategiya|tahlil qil|nima qilish kerak|"
    r"investigat|root cause|report|plan|strategy|compare|correlat|timeline",
    re.I,
)


def route(
    task: str,
    severity: str | None = None,
    question: str | None = None,
    critical_open: bool = False,
) -> Tier:
    """Pick the tier for a task. Pure function, easy to unit test."""
    if task == "explain_incident":
        return {"critical": "critical", "high": "critical", "medium": "standard"}.get(
            severity or "", "fast"
        )
    if task == "ask":
        text = question or ""
        if critical_open or COMPLEX_WORDS.search(text) or len(text) > 400:
            return "critical"
        return "standard" if len(text) > 60 else "fast"
    if task in {"classify", "summarize_log"}:
        return "fast"
    return "standard"


def downgrade(tier: Tier, spent: float, budget: float) -> Tier | None:
    """Return the tier allowed by the budget, or None when the budget is used up."""
    if budget <= 0 or spent >= budget:
        return None
    if spent >= budget * 0.8:
        return TIERS[min(TIERS.index(tier) + 1, len(TIERS) - 1)]
    return tier


@dataclass
class Usage:
    input_tokens: int = 0
    output_tokens: int = 0
    cache_read_tokens: int = 0
    cache_write_tokens: int = 0

    def cost(self, model: str) -> float:
        price = PRICES.get(model)
        if price is None:
            return 0.0
        prompt = self.input_tokens + self.cache_read_tokens + self.cache_write_tokens
        if model.startswith("claude-haiku-5-5") and prompt > 100_000:
            price = HAIKU_LONG
        return round(
            (
                self.input_tokens * price.input
                + self.output_tokens * price.output
                + self.cache_read_tokens * price.cache_read
                + self.cache_write_tokens * price.cache_write
            )
            / 1_000_000,
            6,
        )


@dataclass
class Answer:
    text: str
    model: str
    tier: Tier
    effort: str
    usage: Usage
    latency_ms: int


class ClaudeUnavailable(RuntimeError):
    """Safe to show. `retryable` tells the caller whether a later retry may help."""

    def __init__(self, message: str, retryable: bool = False):
        super().__init__(message)
        self.retryable = retryable


def configured() -> bool:
    return bool(os.getenv("ANTHROPIC_API_KEY", "").strip())


def _post(body: dict, timeout: float) -> dict:
    key = os.getenv("ANTHROPIC_API_KEY", "").strip()
    if not key:
        raise ClaudeUnavailable("ANTHROPIC_API_KEY is not configured")
    base = os.getenv("ANTHROPIC_BASE_URL", "https://api.anthropic.com").rstrip("/")
    request = Request(
        base + "/v1/messages",
        data=json.dumps(body).encode(),
        headers={
            "x-api-key": key,
            "anthropic-version": os.getenv("ANTHROPIC_VERSION", API_VERSION),
            "content-type": "application/json",
        },
    )
    try:
        with urlopen(request, timeout=timeout) as response:
            return json.load(response)
    except HTTPError as error:
        retryable = error.code in {408, 429, 500, 502, 503, 504, 529}
        try:
            detail = json.load(error).get("error", {}).get("type", "")
        except (ValueError, AttributeError):
            detail = ""
        raise ClaudeUnavailable(
            f"Claude API error {error.code} {detail}".strip(), retryable
        ) from None
    except (URLError, TimeoutError, OSError) as error:
        raise ClaudeUnavailable("Claude API is unreachable", True) from error


def complete(
    system: str, user: str, tier: Tier, *, timeout: float | None = None
) -> Answer:
    model = models()[tier]
    effort = EFFORT[tier]
    body = {
        "model": model,
        "max_tokens": MAX_TOKENS[tier],
        # The system prompt is identical across calls, so it is marked for caching.
        "system": [
            {"type": "text", "text": system, "cache_control": {"type": "ephemeral"}}
        ],
        "messages": [{"role": "user", "content": user}],
        "output_config": {"effort": effort},
    }
    timeout = timeout or float(os.getenv("CLAUDE_TIMEOUT_SECONDS", "120"))
    started = time.monotonic()
    for attempt in range(2):
        try:
            data = _post(body, timeout)
            break
        except ClaudeUnavailable as error:
            if not error.retryable or attempt == 1:
                raise
            time.sleep(2)
    text = "".join(
        block.get("text", "")
        for block in data.get("content", [])
        if block.get("type") == "text"
    ).strip()
    usage_data = data.get("usage") or {}
    usage = Usage(
        input_tokens=int(usage_data.get("input_tokens") or 0),
        output_tokens=int(usage_data.get("output_tokens") or 0),
        cache_read_tokens=int(usage_data.get("cache_read_input_tokens") or 0),
        cache_write_tokens=int(usage_data.get("cache_creation_input_tokens") or 0),
    )
    if not text:
        raise ClaudeUnavailable(f"Empty answer (stop_reason={data.get('stop_reason')})")
    return Answer(
        text[:12000],
        data.get("model", model),
        tier,
        effort,
        usage,
        round((time.monotonic() - started) * 1000),
    )


# ------------------------------------------------------------------ redaction

IPV4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
EMAIL = re.compile(r"\b[\w.+-]+@[\w-]+(?:\.[\w-]+)+\b")
SECRET = re.compile(
    r"(?i)\b(password|passwd|pwd|secret|token|api[_-]?key|community|auth[_-]?key|priv[_-]?key)"
    r"(\s*[=:]\s*)(\"[^\"]*\"|'[^']*'|\S+)"
)
USER = re.compile(
    r"(?i)\b(user(?:name)?|for user|for|login|account)(\s*[=:]?\s*)\"?([A-Za-z0-9._-]{2,64})\"?(?=\s+from\b)"
)


@dataclass
class Redactor:
    """Replaces sensitive values with stable placeholders and restores them later."""

    names: list[str] = field(default_factory=list)
    mapping: dict[str, str] = field(default_factory=dict)
    counters: dict[str, int] = field(default_factory=dict)

    def _token(self, kind: str, value: str) -> str:
        for token, original in self.mapping.items():
            if original == value and token.startswith(f"[{kind}-"):
                return token
        self.counters[kind] = self.counters.get(kind, 0) + 1
        token = f"[{kind}-{self.counters[kind]}]"
        self.mapping[token] = value
        return token

    def redact(self, text: str) -> str:
        text = SECRET.sub(lambda m: f"{m[1]}{m[2]}[SECRET]", text)
        text = EMAIL.sub(lambda m: self._token("EMAIL", m[0]), text)
        text = USER.sub(lambda m: f"{m[1]}{m[2]}{self._token('USER', m[3])}", text)

        def ip(match: re.Match) -> str:
            try:
                address = ip_address(match[0])
            except ValueError:
                return match[0]
            # Public attacker addresses are threat context; internal ones identify the customer.
            return match[0] if address.is_global else self._token("HOST", match[0])

        text = IPV4.sub(ip, text)
        for name in sorted(
            {n for n in self.names if n and len(n) >= 3}, key=len, reverse=True
        ):
            text = re.sub(
                re.escape(name),
                lambda _m, n=name: self._token("ASSET", n),
                text,
                flags=re.I,
            )
        return text

    def restore(self, text: str) -> str:
        for token, original in sorted(
            self.mapping.items(), key=lambda item: -len(item[0])
        ):
            text = text.replace(token, original)
        return text
