"""Deterministic sensitive-data detectors and masking.

Used to mask secrets in pentest evidence before it is stored, and by the AI Shield to check prompts before they
reach a model. Every detector is a pattern plus, where one exists, a checksum (Luhn for card numbers, ISO 7064
mod 97 for IBAN), so a hit can always be explained. Nothing here calls a network service.
"""

import re
from dataclasses import dataclass

# Kinds, in the order they are checked. Secrets first: a key inside a URL must be masked as a key.
KINDS = (
    "private_key",
    "nazar_secret",
    "aws_key",
    "github_token",
    "slack_token",
    "jwt",
    "password",
    "card",
    "iban",
    "pinfl",
    "passport_uz",
    "email",
    "phone",
)
SECRET_KINDS = frozenset(KINDS[:7])
PERSONAL_KINDS = frozenset(KINDS[7:])

PATTERNS: dict[str, re.Pattern] = {
    "private_key": re.compile(
        r"-----BEGIN (?:[A-Z]+ )?PRIVATE KEY-----.*?(?:-----END (?:[A-Z]+ )?PRIVATE KEY-----|$)",
        re.S,
    ),
    "nazar_secret": re.compile(r"\bnz[ce]_[A-Za-z0-9_-]{16,}"),
    "aws_key": re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
    "github_token": re.compile(
        r"\b(?:gh[pousr]_[A-Za-z0-9]{36,}|github_pat_[A-Za-z0-9_]{40,})"
    ),
    "slack_token": re.compile(r"\bxox[abposr]-[A-Za-z0-9-]{10,}"),
    "jwt": re.compile(
        r"\beyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"
    ),
    # key=value or key: value where the key names a secret; only the value is masked.
    "password": re.compile(
        r"(?i)(?P<key>\b(?:pass(?:word|wd)?|pwd|secret|api[_-]?key|token|auth(?:orization)?|community)\b"
        r"[\"']?\s*[:=]\s*(?:bearer\s+|basic\s+)?[\"']?)(?P<value>[^\s\"',;&]{3,})"
    ),
    "card": re.compile(r"(?<![\d-])(?:\d[ -]?){12,18}\d(?![\d-])"),
    "iban": re.compile(r"\b[A-Z]{2}\d{2}(?: ?[A-Z0-9]{4}){2,7}(?: ?[A-Z0-9]{1,4})?\b"),
    "pinfl": re.compile(r"(?<!\d)[3-6]\d{13}(?!\d)"),
    "passport_uz": re.compile(r"\b(?:A[ABCD]|FA|K[ABC])\s?\d{7}\b"),
    "email": re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"),
    "phone": re.compile(
        r"(?<![\w+])\+?998[\s-]?\(?\d{2}\)?[\s-]?\d{3}[\s-]?\d{2}[\s-]?\d{2}(?!\d)"
    ),
}


@dataclass(frozen=True)
class Hit:
    kind: str
    start: int
    end: int


def luhn(digits: str) -> bool:
    total = 0
    for index, char in enumerate(reversed(digits)):
        value = int(char)
        if index % 2:
            value *= 2
            if value > 9:
                value -= 9
        total += value
    return total % 10 == 0


def iban_valid(text: str) -> bool:
    compact = text.replace(" ", "")
    if not 15 <= len(compact) <= 34:
        return False
    moved = compact[4:] + compact[:4]
    number = "".join(str(int(char, 36)) for char in moved)
    return int(number) % 97 == 1


def _valid(kind: str, match: re.Match) -> bool:
    text = match.group(0)
    if kind == "card":
        digits = re.sub(r"\D", "", text)
        return 13 <= len(digits) <= 19 and luhn(digits) and len(set(digits)) > 1
    if kind == "iban":
        return iban_valid(text)
    return True


def scan(text: str, kinds: frozenset[str] | None = None) -> list[Hit]:
    """Non-overlapping hits, earliest kind in KINDS winning when two overlap."""
    taken: list[Hit] = []
    for kind in KINDS:
        if kinds is not None and kind not in kinds:
            continue
        for match in PATTERNS[kind].finditer(text):
            if not _valid(kind, match):
                continue
            start, end = match.span("value") if kind == "password" else match.span()
            if any(start < hit.end and hit.start < end for hit in taken):
                continue
            taken.append(Hit(kind, start, end))
    return sorted(taken, key=lambda hit: hit.start)


def counts(hits: list[Hit]) -> dict[str, int]:
    result: dict[str, int] = {}
    for hit in hits:
        result[hit.kind] = result.get(hit.kind, 0) + 1
    return result


def redact(text: str, kinds: frozenset[str] | None = None) -> tuple[str, list[Hit]]:
    hits = scan(text, kinds)
    out, cursor = [], 0
    for hit in hits:
        out.append(text[cursor : hit.start])
        out.append(f"[{hit.kind.upper()} MASKED]")
        cursor = hit.end
    out.append(text[cursor:])
    return "".join(out), hits
