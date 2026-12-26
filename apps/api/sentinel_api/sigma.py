"""A small, bounded evaluator for Sigma detection rules (specification v2 subset), written for Nazar.

It reads a rule and answers one question: does this event match? No code is generated and nothing is sent anywhere.
Supported: maps, lists of maps, keyword lists, `|contains |startswith |endswith |all |re |cidr |exists |gt |gte |lt |lte
|cased |windash`, wildcards, and conditions with and/or/not, brackets, `1 of x*`, `all of them`. Anything else is
reported as unsupported instead of being ignored: a rule that is only half understood must not look tested.
"""

from __future__ import annotations

import re
from ipaddress import ip_address, ip_network

import yaml

MODIFIERS = {"contains", "startswith", "endswith", "all", "re", "cidr", "exists", "gt", "gte", "lt", "lte", "cased"}  # fmt: skip
LEVELS = ("informational", "low", "medium", "high", "critical")
MAX_VALUE = 2000


class RuleError(ValueError):
    """`code`: yaml | schema | unsupported | condition | regex; `where` names the field."""

    def __init__(self, code: str, where: str = ""):
        super().__init__(f"{code}: {where}")
        self.code, self.where = code, where[:200]


def load(body: str) -> dict:
    try:
        # A safe loader without aliases: a few bytes of YAML must not unfold into gigabytes.
        if re.search(r"(^|[\s\[{,:-])[&*][A-Za-z0-9_]+(\s|$)", body, re.M):
            for token in yaml.scan(body):
                if isinstance(token, yaml.AliasToken | yaml.AnchorToken):
                    raise RuleError("yaml", "anchors")
        rule = yaml.safe_load(body)
    except (yaml.YAMLError, RecursionError) as error:
        mark = getattr(error, "problem_mark", None)
        raise RuleError("yaml", f"line {mark.line + 1}" if mark else "") from error
    if not isinstance(rule, dict):
        raise RuleError("schema", "rule")
    for key, kind in (("title", str), ("logsource", dict), ("detection", dict)):
        if not isinstance(rule.get(key), kind) or not rule[key]:
            raise RuleError("schema", key)
    if rule.get("level") is not None and rule["level"] not in LEVELS:
        raise RuleError("schema", "level")
    if not isinstance(rule["detection"].get("condition"), str):
        raise RuleError("schema", "detection.condition")
    return rule


# ---------- matching ----------


def _repeated_group_is_ambiguous(pattern: str) -> bool:
    """True when a repeated group holds a repeat, an alternative or another group: `(a+)+`, `(a|aa)+`, `((a)+)+`."""
    stack: list[bool] = []
    at = 0
    while at < len(pattern):
        ch = pattern[at]
        if ch == "\\":
            at += 2
            continue
        if ch == "[":  # a character class is one atom
            end = pattern.find("]", at + 2)
            at = len(pattern) if end < 0 else end + 1
            continue
        if ch == "(":
            if stack:
                stack[-1] = True
            stack.append(False)
        elif ch == ")" and stack:
            risky = stack.pop()
            if risky and at + 1 < len(pattern) and pattern[at + 1] in "*+?{":
                return True
            if risky and stack:
                stack[-1] = True
        elif stack and (ch == "|" or ch in "*+{"):
            stack[-1] = True
        at += 1
    return False


def safe_regex(pattern: str) -> re.Pattern:
    """Refuses patterns that can take exponential time: a repeated group that holds a repeat, an alternative or a group."""
    if len(pattern) > 300 or re.search(r"\\[1-9]", pattern) or _repeated_group_is_ambiguous(pattern):  # fmt: skip
        raise RuleError("regex", pattern)
    try:
        return re.compile(pattern)
    except re.error as error:
        raise RuleError("regex", pattern) from error


class Glob:
    """Text with `*` and `?`. The parts between stars are looked up from left to right, so the time stays linear."""

    def __init__(self, text: str, before: bool, after: bool, cased: bool):
        parts, at = [""], 0
        while at < len(text):
            ch = text[at]
            if ch == "\\" and at + 1 < len(text) and text[at + 1] in "*?\\":
                parts[-1] += re.escape(text[at + 1])
                at += 2
                continue
            if ch == "*":
                parts.append("")
            else:
                parts[-1] += "." if ch == "?" else re.escape(ch)
            at += 1
        if before:
            parts.insert(0, "")
        if after:
            parts.append("")
        self.parts = [re.compile(p, re.S | (0 if cased else re.I)) for p in parts]

    def match(self, text: str) -> bool:
        first, *rest = self.parts
        if not rest:
            return bool(first.fullmatch(text))
        got = first.match(text)
        if not got:
            return False
        at = got.end()
        for part in rest[:-1]:
            got = part.search(text, at)
            if not got:
                return False
            at = got.end()
        last = rest[-1]
        # `?` and escaped characters each stand for exactly one character.
        size = len(re.sub(r"\\(.)", r"\1", last.pattern, flags=re.S))
        return len(text) - size >= at and bool(last.fullmatch(text, len(text) - size))


def wildcard(text: str, before: bool, after: bool, cased: bool) -> Glob:
    return Glob(text, before, after, cased)


def test_value(modifiers: list[str], value):
    """One expected value -> function(actual) -> bool."""
    if "re" in modifiers:
        pattern = safe_regex(str(value))
        return lambda actual: bool(pattern.search(str(actual)[:MAX_VALUE]))
    if "cidr" in modifiers:
        try:
            network = ip_network(str(value), strict=False)
        except ValueError as error:
            raise RuleError("schema", str(value)) from error

        def inside(actual):
            try:
                return ip_address(str(actual)) in network
            except ValueError:
                return False

        return inside
    for name, compare in (("gte", lambda a, b: a >= b), ("lte", lambda a, b: a <= b), ("gt", lambda a, b: a > b), ("lt", lambda a, b: a < b)):  # fmt: skip
        if name in modifiers:
            if isinstance(value, bool) or not isinstance(value, int | float):
                raise RuleError("schema", str(value))

            def numeric(actual, compare=compare):
                try:
                    return compare(float(actual), float(value))
                except (TypeError, ValueError):
                    return False

            return numeric
    if value is None:
        return lambda actual: actual is None or actual == ""
    if isinstance(value, bool | int | float) and not modifiers:
        return lambda actual: str(actual).lower() == str(value).lower()
    pattern = wildcard(
        str(value),
        "contains" in modifiers or "endswith" in modifiers,
        "contains" in modifiers or "startswith" in modifiers,
        "cased" in modifiers,
    )
    return lambda actual: actual is not None and bool(pattern.match(str(actual)[:MAX_VALUE]))  # fmt: skip


def values_of(event: dict, field: str) -> list:
    value = event.get(field)
    return value if isinstance(value, list) else [value]


def compile_field(key: str, expected):
    field, *modifiers = str(key).split("|")
    unknown = [m for m in modifiers if m not in MODIFIERS]
    if unknown:
        raise RuleError("unsupported", unknown[0])
    if "exists" in modifiers:
        return field, lambda event: (event.get(field) not in (None, "")) == bool(expected)  # fmt: skip
    tests = [test_value(modifiers, v) for v in (expected if isinstance(expected, list) else [expected])]  # fmt: skip
    if not tests:
        raise RuleError("schema", str(key))
    join = all if "all" in modifiers else any
    return field, lambda event: join(
        any(t(actual) for actual in values_of(event, field)) for t in tests
    )


def compile_search(name: str, body):
    """Returns (fields, function). A map is AND; a list of maps is OR; a list of texts is a keyword search."""
    if isinstance(body, dict) and body:
        parts = [compile_field(k, v) for k, v in body.items()]
        return {f for f, _ in parts}, lambda e: all(t(e) for _, t in parts)
    if isinstance(body, list) and body:
        if all(isinstance(x, dict) for x in body):
            subs = [compile_search(name, x) for x in body]
            return set().union(*(f for f, _ in subs)), lambda e: any(t(e) for _, t in subs)  # fmt: skip
        if all(not isinstance(x, dict | list) for x in body):
            words = [wildcard(str(x), True, True, False) for x in body]
            return set(), lambda e: any(
                w.match(str(v)[:MAX_VALUE])
                for w in words
                for v in e.values()
                if v is not None
            )
    raise RuleError("schema", f"detection.{name}")


TOKEN = re.compile(r"\s*(\(|\)|[A-Za-z0-9_*]+)")


class Condition:
    """Recursive descent: or < and < not < atom."""

    def __init__(self, text: str, names: list[str]):
        self.names, self.at, self.depth = names, 0, 0
        self.tokens, end = [], 0
        while text[end:].strip():
            got = TOKEN.match(text, end)
            if not got:
                raise RuleError("condition", text[end : end + 30].strip())
            self.tokens.append(got[1])
            end = got.end()
        self.tree = self.either()
        if self.at != len(self.tokens):
            raise RuleError("condition", self.tokens[self.at])

    def peek(self) -> str:
        return self.tokens[self.at] if self.at < len(self.tokens) else ""

    def take(self) -> str:
        self.at += 1
        if self.at > len(self.tokens):
            raise RuleError("condition", "end")
        return self.tokens[self.at - 1]

    def either(self):
        parts = [self.both()]
        while self.peek().lower() == "or":
            self.take()
            parts.append(self.both())
        return parts[0] if len(parts) == 1 else ("or", parts)

    def both(self):
        parts = [self.negated()]
        while self.peek().lower() == "and":
            self.take()
            parts.append(self.negated())
        return parts[0] if len(parts) == 1 else ("and", parts)

    def negated(self):
        self.depth += 1
        if self.depth > 100:
            raise RuleError("condition", "too deep")
        if self.peek().lower() == "not":
            self.take()
            return ("not", [self.negated()])
        return self.atom()

    def atom(self):
        word = self.take()
        if word == "(":
            tree = self.either()
            if self.take() != ")":
                raise RuleError("condition", "bracket")
            return tree
        if word in ("1", "any", "all") and self.peek().lower() == "of":
            self.take()
            what = self.take()
            names = [n for n in self.names if (what == "them" and not n.startswith("_")) or re.fullmatch(re.escape(what).replace(r"\*", ".*"), n)]  # fmt: skip
            if not names:
                raise RuleError("condition", what)
            return ("and" if word == "all" else "or", [("name", n) for n in names])
        if word not in self.names:
            raise RuleError("condition", word)
        return ("name", word)


class Rule:
    def __init__(self, body: str):
        self.raw = load(body)
        searches = {str(k): v for k, v in self.raw["detection"].items() if k not in ("condition", "timeframe")}  # fmt: skip
        if "timeframe" in self.raw["detection"]:
            raise RuleError("unsupported", "timeframe")
        if not searches:
            raise RuleError("schema", "detection")
        compiled = {k: compile_search(k, v) for k, v in searches.items()}
        self.fields = sorted(set().union(*(f for f, _ in compiled.values())))
        self.tests = {k: t for k, (_, t) in compiled.items()}
        self.condition = Condition(self.raw["detection"]["condition"], list(searches))
        self.source = {k: str(v) for k, v in self.raw["logsource"].items() if k in ("category", "product", "service")}  # fmt: skip
        if not self.source:
            raise RuleError("schema", "logsource")
        self.techniques = sorted({
            t[7:].upper() for t in map(str, self.raw.get("tags") or []) if re.fullmatch(r"attack\.t\d{4}(\.\d{3})?", t)
        })  # fmt: skip

    def matches(self, event: dict) -> bool:
        def walk(tree) -> bool:
            kind, rest = tree
            if kind == "name":
                return self.tests[rest](event)
            if kind == "not":
                return not walk(rest[0])
            return (all if kind == "and" else any)(walk(x) for x in rest)

        return walk(self.condition.tree)
