"""NQL, the Nazar Query Language: parser, typed query model and SQL compiler.

    source.ip:203.0.113.0/24 AND event.severity:(critical OR high) AND NOT event.action:"allowed"

Text typed by a person is never executed. It is parsed into a small tree, every field is looked up in the
data set's own catalog, every value is converted to that field's type, and the compiler emits only SQL
fragments written in this repository, with all values as bound parameters.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from datetime import datetime
from ipaddress import ip_address, ip_network
from typing import Literal

MAX_LENGTH = 2000
MAX_TERMS = 60
MAX_DEPTH = 12
Type = Literal["keyword", "text", "ip", "number", "date", "bool"]


class NqlError(ValueError):
    """`code` is stable (the web app translates it); `position` is a character offset for the editor."""

    def __init__(self, code: str, position: int = 0, detail: str = ""):
        super().__init__(code)
        self.code, self.position, self.detail = code, position, detail

    def body(self) -> dict:
        return {"code": self.code, "position": self.position, "detail": self.detail}


@dataclass(frozen=True)
class Field:
    name: str
    type: Type
    sql: str  # trusted fragment from this repository, never from a request
    values: tuple[str, ...] = ()  # closed vocabulary, for suggestions
    group: bool = True


@dataclass
class Term:
    field: str | None  # None: free text over the data set's text columns
    op: str  # match | exists | > | >= | < | <=
    value: str
    quoted: bool
    position: int


@dataclass
class Not:
    node: object


@dataclass
class Bool:
    op: str  # AND | OR
    nodes: list


WORD = re.compile(r'[^\s()"<>=!:]+')
VALUE = re.compile(r'[^\s()"]+')


class Parser:
    def __init__(self, text: str):
        if len(text) > MAX_LENGTH:
            raise NqlError("too_long", MAX_LENGTH)
        self.text, self.at, self.terms, self.depth = text, 0, 0, 0

    def space(self):
        while self.at < len(self.text) and self.text[self.at].isspace():
            self.at += 1

    def peek(self) -> str:
        self.space()
        return self.text[self.at] if self.at < len(self.text) else ""

    def keyword(self, word: str) -> bool:
        """Consumes AND / OR / NOT (upper or lower case) standing on its own."""
        self.space()
        end = self.at + len(word)
        if self.text[self.at : end].upper() != word:
            return False
        if end < len(self.text) and not (
            self.text[end].isspace() or self.text[end] in '("'
        ):
            return False
        self.at = end
        return True

    def parse(self):
        if not self.text.strip():
            return None
        node = self.either()
        if self.peek():
            raise NqlError("unexpected", self.at, self.text[self.at])
        return node

    def either(self):
        self.depth += 1
        if self.depth > MAX_DEPTH:
            raise NqlError("too_deep", self.at)
        nodes = [self.both()]
        while self.keyword("OR"):
            nodes.append(self.both())
        self.depth -= 1
        return nodes[0] if len(nodes) == 1 else Bool("OR", nodes)

    def both(self):
        nodes = [self.unary()]
        while True:
            if self.keyword("AND"):
                nodes.append(self.unary())
                continue
            # Two terms next to each other mean AND.
            mark = self.at
            if self.peek() in ("", ")"):
                break
            if self.keyword("OR"):
                self.at = mark
                break
            nodes.append(self.unary())
        return nodes[0] if len(nodes) == 1 else Bool("AND", nodes)

    def unary(self):
        negate = False
        while self.keyword("NOT"):
            negate = not negate
        node = self.primary()
        return Not(node) if negate else node

    def primary(self):
        char = self.peek()
        if not char:
            raise NqlError("incomplete", self.at)
        if char == "(":
            start = self.at
            self.at += 1
            node = self.either()
            if self.peek() != ")":
                raise NqlError("unclosed", start)
            self.at += 1
            return node
        if char == '"':
            start = self.at
            return self.term(None, "match", self.string(), True, start)
        start = self.at
        got = WORD.match(self.text, self.at)
        if not got:
            raise NqlError("unexpected", self.at, char)
        name = got[0]
        self.at = got.end()
        op = self.operator()
        if op is None:
            return self.term(None, "match", name, False, start)
        negate = op == "!="
        op = "match" if op in (":", "=", "!=") else op
        node = self.value(name, op, start)
        return Not(node) if negate else node

    def operator(self) -> str | None:
        mark = self.at
        self.space()
        for op in (">=", "<=", "!=", ">", "<", ":", "="):
            if self.text.startswith(op, self.at):
                self.at += len(op)
                # `field:>5` reads the same as `field > 5`.
                if op == ":":
                    for inner in (">=", "<=", ">", "<"):
                        if self.text.startswith(inner, self.at):
                            self.at += len(inner)
                            return inner
                return op
        self.at = mark
        return None

    def string(self) -> str:
        start = self.at
        self.at += 1
        out = []
        while self.at < len(self.text):
            char = self.text[self.at]
            if char == "\\" and self.at + 1 < len(self.text):
                out.append(self.text[self.at + 1])
                self.at += 2
                continue
            self.at += 1
            if char == '"':
                return "".join(out)
            out.append(char)
        raise NqlError("unclosed_quote", start)

    def value(self, field: str, op: str, start: int):
        char = self.peek()
        if not char or char == ")":
            raise NqlError("missing_value", self.at, field)
        if char == "(" and op == "match":
            opened = self.at
            self.at += 1
            nodes, joiner = [self.value(field, op, start)], None
            while self.peek() != ")":
                if not self.peek():
                    raise NqlError("unclosed", opened)
                here = (
                    "OR"
                    if self.keyword("OR")
                    else "AND"
                    if self.keyword("AND")
                    else "OR"
                )
                if joiner and joiner != here:
                    raise NqlError("mixed_list", self.at)
                joiner = here
                nodes.append(self.value(field, op, start))
            self.at += 1
            return nodes[0] if len(nodes) == 1 else Bool(joiner or "OR", nodes)
        if char == '"':
            return self.term(field, op, self.string(), True, start)
        got = VALUE.match(self.text, self.at)
        if not got:
            raise NqlError("missing_value", self.at, field)
        self.at = got.end()
        if op == "match" and got[0] == "*":
            return self.term(field, "exists", "", False, start)
        return self.term(field, op, got[0], False, start)

    def term(self, field, op, value, quoted, position) -> Term:
        self.terms += 1
        if self.terms > MAX_TERMS:
            raise NqlError("too_many", position)
        return Term(field, op, value, quoted, position)


def parse(text: str):
    return Parser(text or "").parse()


def like(value: str, wildcard: bool = False) -> str:
    """ILIKE pattern. % and _ are literal; * is a wildcard only when it was typed outside quotes."""
    out = value.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return out.replace("*", "%") if wildcard else out


class Compiler:
    """Tree -> (SQL with %(name)s placeholders, params). `fields` and `text` come from the data set."""

    def __init__(self, fields: dict[str, Field], text: list[str], prefix: str = "q"):
        self.fields, self.columns, self.prefix = fields, text, prefix
        self.params: dict[str, object] = {}

    def bind(self, value) -> str:
        name = f"{self.prefix}{len(self.params)}"
        self.params[name] = value
        return f"%({name})s"

    def compile(self, node) -> str:
        if node is None:
            return "true"
        if isinstance(node, Not):
            # NULL must count as "does not match", so its negation is true.
            return f"NOT coalesce({self.compile(node.node)}, false)"
        if isinstance(node, Bool):
            return "(" + f" {node.op} ".join(self.compile(n) for n in node.nodes) + ")"
        return self.term(node)

    def term(self, term: Term) -> str:
        if term.field is None:
            pattern = self.bind(f"%{like(term.value, not term.quoted)}%")
            return "(" + " OR ".join(f"{c} ILIKE {pattern}" for c in self.columns) + ")"
        field = self.fields.get(term.field)
        if not field:
            raise NqlError("unknown_field", term.position, term.field)
        if term.op == "exists":
            return f"({field.sql}) IS NOT NULL"
        return getattr(self, field.type)(field, term)

    def bad(self, term: Term):
        raise NqlError("bad_value", term.position, term.value[:60])

    def keyword(self, field: Field, term: Term) -> str:
        if term.op != "match":
            raise NqlError("not_comparable", term.position, field.name)
        if "*" in term.value and not term.quoted:
            return f"{field.sql} ILIKE {self.bind(like(term.value, True))}"
        return f"lower({field.sql}) = lower({self.bind(term.value)})"

    def text(self, field: Field, term: Term) -> str:
        if term.op != "match":
            raise NqlError("not_comparable", term.position, field.name)
        return f"{field.sql} ILIKE {self.bind('%' + like(term.value, not term.quoted) + '%')}"

    def ip(self, field: Field, term: Term) -> str:
        if term.op != "match":
            raise NqlError("not_comparable", term.position, field.name)
        value = term.value
        try:
            if "*" in value:
                parts = value.split(".")
                keep = parts.index("*")
                if not keep or any(p != "*" for p in parts[keep:]):
                    self.bad(term)
                value = ".".join(parts[:keep] + ["0"] * (4 - keep)) + f"/{keep * 8}"
            if "/" in value:
                return f"{field.sql} <<= {self.bind(str(ip_network(value, strict=False)))}::inet"
            return f"{field.sql} = {self.bind(str(ip_address(value)))}::inet"
        except ValueError as error:
            raise NqlError("bad_ip", term.position, term.value[:60]) from error

    def number(self, field: Field, term: Term) -> str:
        try:
            value = float(term.value)
            if value != value or abs(value) > 1e18:
                self.bad(term)
        except ValueError as error:
            raise NqlError("bad_number", term.position, term.value[:60]) from error
        return (
            f"{field.sql} {'=' if term.op == 'match' else term.op} {self.bind(value)}"
        )

    def date(self, field: Field, term: Term) -> str:
        try:
            value = datetime.fromisoformat(term.value)
        except ValueError as error:
            raise NqlError("bad_date", term.position, term.value[:60]) from error
        if term.op == "match":
            if len(term.value) > 10:
                return f"{field.sql} = {self.bind(value)}"
            day = self.bind(value)
            return f"({field.sql} >= {day} AND {field.sql} < {day} + interval '1 day')"
        return f"{field.sql} {term.op} {self.bind(value)}"

    def bool(self, field: Field, term: Term) -> str:
        if term.op != "match" or term.value.lower() not in ("true", "false"):
            self.bad(term)
        return f"{field.sql} = {self.bind(term.value.lower() == 'true')}"


def compile_query(
    text: str, fields: dict[str, Field], text_columns: list[str], prefix: str = "q"
) -> tuple[str, dict]:
    compiler = Compiler(fields, text_columns, prefix)
    return compiler.compile(parse(text)), compiler.params


def quote(value: object) -> str:
    text = str(value).replace("\\", "\\\\").replace('"', '\\"')
    return f'"{text}"'


def filter_nql(field: str, op: str, value: object, negate: bool) -> str:
    """One visual filter as NQL. The visual builder and the editor share this single model."""
    if op == "exists":
        out = f"{field}:*"
    elif op == "in":
        out = f"{field}:(" + " OR ".join(quote(v) for v in value) + ")"  # type: ignore[union-attr]
    elif op == "is":
        out = f"{field}:{quote(value)}"
    elif op in (">", ">=", "<", "<="):
        out = f"{field} {op} {quote(value)}"
    else:
        raise NqlError("bad_operator", 0, op)
    return f"NOT {out}" if negate else out
