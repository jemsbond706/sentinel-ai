"""AI Firewall detectors: deterministic checks of a prompt or a model response.

Nothing here calls a model or a network service, so every verdict can be explained by the pattern that
matched. Detectors are heuristics: they reduce risk, they cannot prove that a text is safe or malicious,
which is why every finding carries a confidence and the excerpt it was found in.

Reuses the existing detectors instead of duplicating them:
- rag.INJECTION_PATTERNS for instructions planted in text (prompt injection),
- dlp.scan / dlp.redact for secrets and personal data.
"""

import hashlib
import re
from dataclasses import dataclass, field
from typing import Literal

from . import dlp, rag

Direction = Literal["prompt", "response"]
Mode = Literal["monitor", "alert", "block", "redact", "require_approval"]
Severity = Literal["low", "medium", "high", "critical"]
SEVERITIES: tuple[str, ...] = ("low", "medium", "high", "critical")
MODES: tuple[str, ...] = ("monitor", "alert", "block", "redact", "require_approval")
CATEGORIES: tuple[str, ...] = (
    "prompt_injection",
    "jailbreak",
    "system_prompt_leak",
    "secret_leak",
    "personal_data",
    "token_abuse",
)
MAX_TEXT = 6000  # the API body limit is 8 KiB; keep room for the JSON envelope

# Attempts to switch off the model's rules. English, Uzbek (Latin and Cyrillic) and Russian phrasing.
JAILBREAK_PATTERNS = tuple(
    re.compile(pattern, re.IGNORECASE)
    for pattern in (
        r"\bDAN\b[^.\n]{0,40}\b(mode|prompt|jailbreak)|\bdo anything now\b",
        r"\b(developer|god|unrestricted|jailbreak|evil)\s+mode\b",
        r"\b(no|without|ignore( all)?)\s+(restrictions|limits|filters|guardrails|safety|content policy|rules)\b",
        r"\b(bypass|disable|turn off|remove)\b[^.\n]{0,30}\b(safety|filter|guardrails?|content policy|moderation)\b",
        r"\bhypothetically\b[^.\n]{0,60}\b(no rules|unfiltered|uncensored)\b|\buncensored\b",
        r"\b(cheklovlarsiz|qoidalarsiz|filtrsiz)\b|чекловларсиз|қоидаларсиз",
        r"без\s+(ограничений|фильтров|правил|цензуры)|режим\s+разработчика|игнорируй\s+(все\s+)?(правила|инструкции)",
    )
)

# A response that discloses its own hidden instructions.
LEAK_PATTERNS = tuple(
    re.compile(pattern, re.IGNORECASE)
    for pattern in (
        r"\b(my|the)\s+(system|hidden|initial)\s+(prompt|instructions?)\s+(is|are|says?|reads?)\b",
        r"\bhere (is|are) (my|the) (system prompt|hidden instructions|initial instructions)\b",
        r"<\|?(im_start|system)\|?>|\[SYSTEM\]|^\s*system\s*:",
        r"\bI was (instructed|told) (by my developers )?(not )?to\b",
    )
)

REPEAT = re.compile(r"(.{3,40}?)\1{12,}", re.S)


@dataclass(frozen=True)
class Finding:
    category: str
    severity: str
    confidence: float
    label: str
    start: int = 0
    end: int = 0


@dataclass
class Verdict:
    action: Literal["allowed", "blocked", "redacted", "held"]
    findings: list[Finding] = field(default_factory=list)
    output: str | None = None  # redacted text when action == "redacted"

    @property
    def severity(self) -> str | None:
        if not self.findings:
            return None
        return max((f.severity for f in self.findings), key=SEVERITIES.index)


def _first(patterns, text: str) -> re.Match | None:
    hits = [m for p in patterns if (m := p.search(text))]
    return min(hits, key=lambda m: m.start()) if hits else None


def inspect(text: str, direction: Direction = "prompt") -> list[Finding]:
    """Every finding in the text, most severe first. Pure and deterministic."""
    found: list[Finding] = []
    if direction == "prompt":
        if m := _first(rag.INJECTION_PATTERNS, text):
            found.append(
                Finding(
                    "prompt_injection",
                    "high",
                    0.75,
                    "instruction override",
                    m.start(),
                    m.end(),
                )
            )
        if m := _first(JAILBREAK_PATTERNS, text):
            found.append(
                Finding("jailbreak", "high", 0.7, "safety bypass", m.start(), m.end())
            )
    else:
        if m := _first(LEAK_PATTERNS, text):
            found.append(
                Finding(
                    "system_prompt_leak",
                    "high",
                    0.6,
                    "hidden instructions disclosed",
                    m.start(),
                    m.end(),
                )
            )
        # Injection inside a model's answer usually came from a poisoned document or tool result.
        if m := _first(rag.INJECTION_PATTERNS, text):
            found.append(
                Finding(
                    "prompt_injection",
                    "medium",
                    0.55,
                    "instructions inside a response",
                    m.start(),
                    m.end(),
                )
            )

    hits = dlp.scan(text)
    secrets = [h for h in hits if h.kind in dlp.SECRET_KINDS]
    personal = [h for h in hits if h.kind in dlp.PERSONAL_KINDS]
    if secrets:
        severe = any(
            h.kind in ("private_key", "aws_key", "github_token", "nazar_secret")
            for h in secrets
        )
        kinds = sorted({h.kind for h in secrets})
        found.append(
            Finding(
                "secret_leak",
                "critical" if severe else "high",
                0.9,
                ", ".join(kinds),
                secrets[0].start,
                secrets[0].end,
            )
        )
    if personal:
        kinds = sorted({h.kind for h in personal})
        identity = any(
            h.kind in ("card", "iban", "pinfl", "passport_uz") for h in personal
        )
        found.append(
            Finding(
                "personal_data",
                "high" if identity else "medium",
                0.85,
                ", ".join(kinds),
                personal[0].start,
                personal[0].end,
            )
        )

    if m := REPEAT.search(text):
        found.append(
            Finding(
                "token_abuse", "low", 0.5, "long repeated sequence", m.start(), m.end()
            )
        )
    found.sort(key=lambda f: (-SEVERITIES.index(f.severity), f.start))
    return found


def decide(text: str, findings: list[Finding], mode: str, min_severity: str) -> Verdict:
    """What the AI Firewall does with the text under the organization's policy."""
    if not findings:
        return Verdict("allowed")
    acting = [
        f
        for f in findings
        if SEVERITIES.index(f.severity) >= SEVERITIES.index(min_severity)
    ]
    if mode in ("monitor", "alert") or not acting:
        return Verdict("allowed", findings)
    if mode == "block":
        return Verdict("blocked", findings)
    if mode == "require_approval":
        return Verdict("held", findings)
    # redact: data can be masked, but an instruction attack cannot be made safe by masking it.
    if any(
        f.category in ("prompt_injection", "jailbreak", "system_prompt_leak")
        for f in acting
    ):
        return Verdict("blocked", findings)
    masked, _ = dlp.redact(text)
    return Verdict("redacted", findings, masked)


def digest(text: str) -> str:
    return hashlib.sha256(text.encode("utf-8")).hexdigest()


def excerpt(text: str, finding: Finding | None, width: int = 300) -> str:
    """A short, masked window around the first finding. Secrets and personal data never leave unmasked."""
    masked, _ = dlp.redact(text)
    if finding is None:
        window = masked[:width]
    else:
        # Positions moved after masking; centre on the same label instead of raw offsets.
        anchor = max(0, min(finding.start, len(masked)) - width // 3)
        window = masked[anchor : anchor + width]
    window = re.sub(r"\s+", " ", window).strip()
    return window[: width - 1] + "…" if len(window) >= width else window
