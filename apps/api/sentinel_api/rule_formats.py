"""Five rule formats read, checked and tried offline: Sigma YAML, YARA, Wazuh XML (`local_rules.xml`), Suricata
signatures (`local.rules`) and Nazar correlation rules.

What "tried offline" means here, per format, so a result is never read as more than it is:
- Sigma: the existing bounded evaluator (`sigma.py`) over Nazar's normalized events, with a published field taxonomy
  mapped onto Nazar names (a processing pipeline of our own). Conversion to any SIEM query language is NOT done here.
- YARA: a subset (text, hex with `??`, regex strings; `any/all/N of them`, `and/or/not`, `filesize`) over file bytes.
  Modules (`pe.`, `math.`), jumps and `for` loops are reported as unsupported. The `yara` program is the reference.
- Wazuh: `match`, `regex`, `field`, `decoded_as`, `program_name`, `srcip`, `dstip`, `if_sid` inside the same file, over
  a decoded view of the event. A parent rule from the stock ruleset is listed as an assumption. `wazuh-logtest` is the
  reference.
- Suricata: header and `msg/sid/rev/classtype/content/nocase/pcre/flow` with sticky buffers `http.uri`,
  `http.user_agent`, `http.method`, `http.host`, `dns.query`, `tls.sni`, matched against EVE metadata. This is an
  approximation: `suricata -r capture.pcap` is the reference.
- Correlation: an ordered list of steps (each a set of field conditions) within a time window.

No rule is ever installed on a sensor by this module.
"""

from __future__ import annotations

import hashlib
import json
import functools
import re
import xml.etree.ElementTree as ET
from dataclasses import dataclass, field

from . import sigma

FORMATS = ("sigma", "yara", "wazuh", "suricata", "correlation")
MAX_BODY = 64 * 1024


@dataclass
class Checked:
    """The outcome of reading a rule: errors make it unusable, warnings and unsupported parts do not."""

    format: str
    ok: bool
    name: str = ""
    identifier: str = ""
    level: str | None = None
    techniques: list[str] = field(default_factory=list)
    errors: list[str] = field(default_factory=list)
    warnings: list[str] = field(default_factory=list)
    unsupported: list[str] = field(default_factory=list)
    assumptions: list[str] = field(default_factory=list)
    parsed: object = None

    def public(self) -> dict:
        return {k: v for k, v in self.__dict__.items() if k != "parsed"}


def body_hash(body: str) -> str:
    return hashlib.sha256(re.sub(r"\s+", " ", body).strip().encode()).hexdigest()


TECHNIQUE = re.compile(r"\bT\d{4}(?:\.\d{3})?\b")


# ---------- Sigma ----------

# Field names of the Sigma taxonomy (process_creation, network_connection, file_event, registry, webserver)
# read from Nazar's normalized event. The left side follows the SigmaHQ taxonomy appendix.
SIGMA_FIELDS = {
    "Image": ("image", "audit.exe"), "CommandLine": ("cmdline",), "ParentImage": ("parent_image",), "User": ("user",),
    "OriginalFileName": ("process_name",), "CurrentDirectory": ("audit.cwd",), "Hashes": ("file_hash",),
    "DestinationIp": ("dest_ip",), "DestinationPort": ("dest_port",), "SourceIp": ("src_ip",), "Protocol": ("protocol",),
    "TargetFilename": ("target_filename", "audit.file.name"), "TargetObject": ("target_object",),
    "Details": ("registry.details",), "EventType": ("registry.event_type",),
    "cs-uri-query": ("http.url",), "cs-uri-stem": ("http.url",), "c-uri": ("http.url",), "c-useragent": ("http.user_agent",),
    "cs-user-agent": ("http.user_agent",), "cs-method": ("http.method",), "cs-host": ("http.hostname",),
    "query": ("dns.rrname",),
}  # fmt: skip
CATEGORY_KIND = {
    "process_creation": {"process"}, "network_connection": {"network", "flow"}, "file_event": {"file"},
    "registry_event": {"registry"}, "registry_set": {"registry"}, "registry_add": {"registry"},
    "webserver": {"http"}, "proxy": {"http"}, "dns": {"dns"}, "firewall": {"flow", "alert"},
}  # fmt: skip
# The query languages a Sigma rule can be turned into with sigma-cli and a pySigma backend. Nazar does not run them.
SIGMA_BACKENDS = (
    ("splunk", "sigma convert -t splunk -p {pipeline} {file}"),
    ("elasticsearch", "sigma convert -t lucene -p ecs_windows {file}"),
    ("opensearch", "sigma convert -t opensearch_lucene -p ecs_windows {file}"),
)


def sigma_view(event: dict) -> dict:
    view = dict(event)
    for name, sources in SIGMA_FIELDS.items():
        for source in sources:
            if event.get(source) not in (None, ""):
                view.setdefault(name, event[source])
                break
    return view


def sigma_applies(rule: sigma.Rule, event: dict) -> bool:
    source = rule.source
    product = source.get("product")
    if product and product not in (event.get("platform"), event.get("event_origin")):
        return False
    category = source.get("category")
    if (
        category
        and category in CATEGORY_KIND
        and event.get("kind") not in CATEGORY_KIND[category]
    ):
        return False
    service = source.get("service")
    return not service or service in (
        event.get("event_origin"),
        "auditd" if event.get("event_origin") == "auditd" else None,
    )


def check_sigma(body: str) -> Checked:
    try:
        rule = sigma.Rule(body)
    except sigma.RuleError as error:
        return Checked(
            "sigma", False, errors=[f"{error.code}: {error.where}".rstrip(": ")]
        )
    out = Checked("sigma", True, name=str(rule.raw.get("title")), identifier=str(rule.raw.get("id") or ""),
                  level=rule.raw.get("level"), techniques=rule.techniques, parsed=rule)  # fmt: skip
    if not rule.raw.get("id"):
        out.warnings.append("no id: the rule cannot be tracked across exports")
    if rule.raw.get("status") in (None, "experimental", "test"):
        out.warnings.append(f"status {rule.raw.get('status') or 'missing'}")
    unknown = [
        f
        for f in rule.fields
        if f.split("|")[0] not in SIGMA_FIELDS and f not in NAZAR_NAMES
    ]
    if unknown:
        out.warnings.append(
            "fields outside the Nazar pipeline: " + ", ".join(unknown[:10])
        )
    return out


def sigma_backends(file: str = "rule.yml", product: str | None = None) -> list[dict]:
    pipeline = "sysmon" if product == "windows" else "<pipeline>"
    out = [{"backend": "nazar-offline", "status": "evaluated", "command": None, "note": "Nazar evaluator over normalized events"}]  # fmt: skip
    for name, command in SIGMA_BACKENDS:
        out.append({"backend": name, "status": "not_converted", "command": command.format(pipeline=pipeline, file=file),
                    "note": "needs sigma-cli and the backend plugin; the converted query has not been run against that system"})  # fmt: skip
    out.append({"backend": "wazuh", "status": "no_backend", "command": None, "note": "write the native Wazuh XML rule instead"})  # fmt: skip
    return out


NAZAR_NAMES = {
    "event_origin", "platform", "host", "kind", "src_ip", "dest_ip", "dest_port", "protocol", "process_name", "cmdline",
    "file_hash", "rule_id", "severity", "image", "parent_image", "user", "target_filename", "target_object",
    "http.url", "http.user_agent", "http.method", "http.hostname", "http.status", "dns.rrname", "tls.sni", "signature",
    "audit.key", "audit.exe", "audit.euid", "audit.uid", "audit.syscall", "audit.file.name", "audit.cwd", "result",
}  # fmt: skip


# ---------- YARA ----------

YARA_RULE = re.compile(
    r"(?:(?:private|global)\s+)*rule\s+([A-Za-z_]\w{0,127})\s*(?::\s*([\w ]+?))?\s*\{",
    re.S,
)
YARA_STRING = re.compile(
    r"^\s*(\$\w*)\s*=\s*(\"(?:[^\"\\]|\\.)*\"|\{[^}]*\}|/(?:[^/\\]|\\.)+/[is]*)\s*([\w ]*)$"
)


@dataclass
class YaraRule:
    name: str
    strings: dict[str, tuple[str, object, set]]
    condition: str
    meta: dict


def yara_sections(block: str) -> dict[str, str]:
    parts = re.split(r"^\s*(meta|strings|condition)\s*:\s*$", block, flags=re.M)
    sections = {}
    for i in range(1, len(parts) - 1, 2):
        sections[parts[i]] = parts[i + 1]
    return sections


def yara_unescape(text: str) -> bytes:
    out, i = bytearray(), 0
    while i < len(text):
        ch = text[i]
        if ch == "\\" and i + 1 < len(text):
            nxt = text[i + 1]
            if nxt == "x" and i + 3 < len(text):
                out.append(int(text[i + 2 : i + 4], 16))
                i += 4
                continue
            out += {"n": b"\n", "t": b"\t", "r": b"\r", '"': b'"', "\\": b"\\"}.get(
                nxt, nxt.encode()
            )
            i += 2
            continue
        out += ch.encode("utf-8")
        i += 1
    return bytes(out)


@functools.lru_cache(maxsize=512)
def _user_pattern(pattern: str, flags: int) -> re.Pattern | None:
    try:
        sigma.safe_regex(pattern)
    except sigma.RuleError:
        return None  # refused at validation too; an unsafe pattern never runs
    try:
        return re.compile(pattern, flags)
    except re.error:
        return None


def user_search(pattern: str, text: str, flags: int = 0) -> bool:
    """A rule author's regular expression, only after the ReDoS check."""
    compiled = _user_pattern(pattern, flags)
    return compiled is not None and compiled.search(text) is not None


def yara_matcher(kind: str, value: str, mods: set):
    if kind == "text":
        raw = yara_unescape(value)
        needles = []
        if "wide" in mods:
            needles.append(raw.decode("utf-8", "replace").encode("utf-16-le"))
        if "ascii" in mods or "wide" not in mods:
            needles.append(raw)
        if "nocase" in mods:
            lowered = [n.lower() for n in needles]
            return lambda data: (lambda low: any(n in low for n in lowered))(
                data.lower()
            )
        return lambda data: any(n in data for n in needles)
    if kind == "hex":
        tokens = value.split()
        if any(t in ("(", ")", "|") or t.startswith("[") for t in tokens):
            raise ValueError("hex jumps and alternatives")
        pattern = b"".join(
            b"." if t == "??" else re.escape(bytes.fromhex(t)) for t in tokens
        )
        compiled = re.compile(pattern, re.S)
        return lambda data: compiled.search(data) is not None
    flags = re.S | (re.I if "i" in mods else 0)
    sigma.safe_regex(value)
    compiled = re.compile(value.encode(), flags)  # checked above
    return lambda data: compiled.search(data) is not None


def check_yara(body: str) -> Checked:
    if len(body) > MAX_BODY:
        return Checked("yara", False, errors=["too large"])
    if re.search(r"^\s*(import|include)\s+\"", body, re.M):
        unsupported = ["import/include"]
    else:
        unsupported = []
    heads = list(YARA_RULE.finditer(body))
    if not heads:
        return Checked("yara", False, errors=["no rule"])
    if len(heads) > 1:
        return Checked("yara", False, errors=["one rule per entry"])
    head = heads[0]
    depth, end = 0, None
    for i in range(head.end() - 1, len(body)):
        if body[i] == "{" and not _in_string(body, i):
            depth += 1
        elif body[i] == "}" and not _in_string(body, i):
            depth -= 1
            if depth == 0:
                end = i
                break
    if end is None:
        return Checked("yara", False, name=head[1], errors=["unbalanced braces"])
    sections = yara_sections(body[head.end() : end])
    out = Checked(
        "yara", True, name=head[1], identifier=head[1], unsupported=unsupported
    )
    if "condition" not in sections or not sections["condition"].strip():
        out.ok = False
        out.errors.append("no condition")
        return out
    strings: dict[str, tuple[str, object, set]] = {}
    for line in (sections.get("strings") or "").splitlines():
        if not line.strip() or line.strip().startswith("//"):
            continue
        m = YARA_STRING.match(line)
        if not m:
            out.ok = False
            out.errors.append(f"string: {line.strip()[:80]}")
            continue
        name, value, mods = m[1], m[2], set(m[3].split())
        kind = (
            "text"
            if value.startswith('"')
            else "hex"
            if value.startswith("{")
            else "regex"
        )
        inner = value[1:-1] if kind != "regex" else value[1 : value.rindex("/")]
        if kind == "regex":
            mods |= set(value[value.rindex("/") + 1 :])
        try:
            if len(strings) >= 200:
                out.ok = False
                out.errors.append("more than 200 strings")
                break
            strings[name] = (kind, yara_matcher(kind, inner, mods), mods)
        except (ValueError, sigma.RuleError) as error:
            out.unsupported.append(f"{name}: {error}")
    meta = dict(
        re.findall(r'^\s*(\w+)\s*=\s*"([^"]*)"', sections.get("meta") or "", re.M)
    )
    out.techniques = sorted(set(TECHNIQUE.findall(" ".join(meta.values()))))
    condition = " ".join(sections["condition"].split())
    if re.search(
        r"\b(pe|elf|math|hash|dotnet|cuckoo|magic)\.|\bfor\b|@|#|!\$|\bat\b|\bin\s*\(",
        condition,
    ):
        out.unsupported.append("condition uses modules, loops or offsets")
    else:
        try:
            yara_condition(condition, {k: False for k in strings}, 0)
        except ValueError as error:
            out.ok = False
            out.errors.append(f"condition: {error}")
    out.parsed = YaraRule(head[1], strings, condition, meta)
    return out


def _in_string(text: str, at: int) -> bool:
    line_start = text.rfind("\n", 0, at) + 1
    return text[line_start:at].count('"') % 2 == 1


def yara_condition(condition: str, hits: dict[str, bool], size: int) -> bool:
    expr = condition
    names = sorted(hits, key=len, reverse=True)

    def count_of(group: str) -> list[bool]:
        if group == "them":
            return list(hits.values())
        prefixes = [g.strip() for g in group.strip("()").split(",")]
        return [
            v
            for k, v in hits.items()
            if any(
                k == p or (p.endswith("*") and k.startswith(p[:-1])) for p in prefixes
            )
        ]

    def of(m: re.Match) -> str:
        quantity, group = m[1], m[2]
        values = count_of(group)
        need = (
            len(values)
            if quantity == "all"
            else 1
            if quantity == "any"
            else int(quantity)
        )
        return " True " if values and sum(values) >= need else " False "

    expr = re.sub(r"\b(all|any|\d+)\s+of\s+(them|\([^)]*\))", of, expr)
    expr = re.sub(r"\bfilesize\b", str(size), expr)
    expr = re.sub(
        r"(\d+)\s*(KB|MB)\b",
        lambda m: str(int(m[1]) * (1024 if m[2] == "KB" else 1024 * 1024)),
        expr,
    )
    for name in names:
        expr = re.sub(re.escape(name) + r"(?!\w)", f" {hits[name]} ", expr)
    if re.search(r"\$\w*", expr):
        raise ValueError("unknown string")
    tokens = re.findall(r"True|False|and|or|not|\(|\)|<=|>=|==|!=|<|>|\d+|\S", expr)
    allowed = {
        "True",
        "False",
        "and",
        "or",
        "not",
        "(",
        ")",
        "<",
        ">",
        "<=",
        ">=",
        "==",
        "!=",
    }
    if any(t not in allowed and not t.isdigit() for t in tokens):
        raise ValueError("unsupported token")
    if len(tokens) > 2000 or tokens.count("(") + tokens.count("not") > 200:
        raise ValueError("condition too deep")  # the reader below is recursive
    return bool(_evaluate(tokens))


def _evaluate(tokens: list[str]):
    """A tiny recursive-descent reader for and/or/not/comparison: no `eval`, no names, no calls."""
    pos = 0

    def peek():
        return tokens[pos] if pos < len(tokens) else None

    def take():
        nonlocal pos
        if pos >= len(tokens):
            raise ValueError("unexpected end")
        pos += 1
        return tokens[pos - 1]

    def atom():
        t = take() if peek() is not None else None
        if t is None:
            raise ValueError("unexpected end")
        if t == "(":
            v = disjunction()
            if take() != ")":
                raise ValueError("missing )")
            return v
        if t == "not":
            return not atom()
        if t in ("True", "False"):
            return t == "True"
        if t.isdigit():
            left = int(t)
            op = take() if peek() in ("<", ">", "<=", ">=", "==", "!=") else None
            if op is None:
                return left != 0
            right = take()
            if not right.isdigit():
                raise ValueError("number expected")
            right = int(right)
            return {"<": left < right, ">": left > right, "<=": left <= right, ">=": left >= right, "==": left == right, "!=": left != right}[op]  # fmt: skip
        raise ValueError(f"unexpected {t}")

    def conjunction():
        v = atom()
        while peek() == "and":
            take()
            v = atom() and v
        return v

    def disjunction():
        v = conjunction()
        while peek() == "or":
            take()
            v = conjunction() or v
        return v

    value = disjunction()
    if pos != len(tokens):
        raise ValueError("trailing tokens")
    return value


def yara_scan(rule: YaraRule, data: bytes) -> dict:
    hits = {name: matcher(data) for name, (_, matcher, _) in rule.strings.items()}
    return {
        "matched": yara_condition(rule.condition, hits, len(data)),
        "strings": sorted(k for k, v in hits.items() if v),
    }


# ---------- Wazuh ----------

WAZUH_KNOWN = {"if_sid", "if_group", "match", "regex", "field", "decoded_as", "program_name", "srcip", "dstip",
               "description", "mitre", "group", "options", "info", "same_source_ip", "frequency", "timeframe",
               "if_matched_sid", "list", "hostname", "user", "location"}  # fmt: skip
WAZUH_EVALUATED = {"if_sid", "match", "regex", "field", "decoded_as", "program_name", "srcip", "dstip", "description", "mitre", "group", "options", "info"}  # fmt: skip


@dataclass
class WazuhRule:
    id: int
    level: int
    description: str
    groups: list[str]
    tests: list[tuple[str, str, str | None]]
    parents: list[int]
    techniques: list[str]


def refuse_entities(body: str) -> str | None:
    return "DOCTYPE or ENTITY" if re.search(r"<!(DOCTYPE|ENTITY)", body, re.I) else None


def check_wazuh(body: str) -> Checked:
    if len(body) > MAX_BODY:
        return Checked("wazuh", False, errors=["too large"])
    if refuse_entities(body):
        return Checked("wazuh", False, errors=["DOCTYPE or ENTITY is refused"])
    try:
        root = ET.fromstring(f"<nazar>{body}</nazar>")
    except ET.ParseError as error:
        return Checked("wazuh", False, errors=[f"xml: {error}"])
    rules = [(g, r) for g in root.iter("group") for r in g.findall("rule")]
    if not rules:
        return Checked("wazuh", False, errors=["no <group><rule> found"])
    out = Checked("wazuh", True)
    parsed: list[WazuhRule] = []
    own = set()
    for group, element in rules:
        rid, level = element.get("id", ""), element.get("level", "")
        if not rid.isdigit() or not level.isdigit():
            out.errors.append(f"rule {rid or '?'}: id and level must be numbers")
            continue
        rid_n, level_n = int(rid), int(level)
        if not 100000 <= rid_n <= 120000:
            out.errors.append(f"rule {rid}: custom rule IDs belong in 100000-120000")
        if level_n > 16:
            out.errors.append(f"rule {rid}: level above 16")
        description = (element.findtext("description") or "").strip()
        if not description:
            out.errors.append(f"rule {rid}: no description")
        tests: list[tuple[str, str, str | None]] = []
        for child in element:
            tag = child.tag
            if tag not in WAZUH_KNOWN:
                out.errors.append(f"rule {rid}: unknown element <{tag}>")
            elif tag not in WAZUH_EVALUATED:
                out.unsupported.append(f"rule {rid}: <{tag}> is not evaluated offline")
            if tag in (
                "match",
                "regex",
                "program_name",
                "srcip",
                "dstip",
                "decoded_as",
            ):
                tests.append((tag, (child.text or "").strip(), None))
            elif tag == "field":
                tests.append(("field", (child.text or "").strip(), child.get("name")))
            if tag in ("regex", "field"):
                try:
                    sigma.safe_regex((child.text or "").strip())
                except sigma.RuleError:
                    out.errors.append(
                        f"rule {rid}: unsafe or invalid regular expression"
                    )
        parents = [int(x) for x in re.findall(r"\d+", element.findtext("if_sid") or "")]
        techniques = [(m.text or "").strip() for m in element.iter("id") if m.text]
        groups = [g for g in (group.get("name") or "").split(",") if g] + [g for g in (element.findtext("group") or "").split(",") if g]  # fmt: skip
        parsed.append(
            WazuhRule(rid_n, level_n, description, groups, tests, parents, techniques)
        )
        own.add(rid_n)
    for rule in parsed:
        for parent in rule.parents:
            if parent not in own:
                out.assumptions.append(
                    f"rule {rule.id}: parent {parent} comes from the installed ruleset and is assumed to have matched"
                )
    if out.errors:
        out.ok = False
    first = parsed[0] if parsed else None
    if first:
        out.name, out.identifier = first.description, str(first.id)
        out.level = wazuh_level(max(r.level for r in parsed))
        out.techniques = sorted({t for r in parsed for t in r.techniques})
    out.parsed = parsed
    return out


def wazuh_level(level: int) -> str:
    return "critical" if level >= 13 else "high" if level >= 10 else "medium" if level >= 7 else "low" if level >= 4 else "informational"  # fmt: skip


def wazuh_view(event: dict) -> dict:
    """The event as Wazuh's decoders would present it: `full_log`, `decoder`, and `audit.*` names for auditd."""
    view = {k: v for k, v in event.items() if isinstance(v, str | int | float)}
    view["full_log"] = event.get("full_log") or event.get("raw") or ""
    view["decoder"] = event.get("decoder") or ("auditd" if event.get("event_origin") == "auditd" else event.get("event_origin"))  # fmt: skip
    if event.get("cmdline"):
        view["audit.command"] = event.get("audit.comm") or event.get("process_name")
    view["srcip"], view["dstip"] = event.get("src_ip"), event.get("dest_ip")
    return view


def sregex(pattern: str, text: str) -> bool:
    """Wazuh's simple matcher: `|` separates alternatives, `^` and `$` anchor, `!` negates. Case-insensitive."""
    negate = pattern.startswith("!")
    pattern = pattern[1:] if negate else pattern
    low = text.lower()
    hit = False
    for part in pattern.split("|"):
        p = part.lower()
        if p.startswith("^") and p.endswith("$"):
            hit = low == p[1:-1]
        elif p.startswith("^"):
            hit = low.startswith(p[1:])
        elif p.endswith("$"):
            hit = low.endswith(p[:-1])
        else:
            hit = p in low
        if hit:
            break
    return hit != negate


def wazuh_match(rules: list[WazuhRule], event: dict) -> list[WazuhRule]:
    view = wazuh_view(event)
    fired: list[WazuhRule] = []
    by_id = {r.id: r for r in rules}
    for rule in rules:
        if any(p in by_id and by_id[p] not in fired for p in rule.parents):
            continue
        ok = True
        for tag, value, name in rule.tests:
            if tag == "match":
                ok = sregex(value, str(view["full_log"]))
            elif tag == "regex":
                ok = user_search(value, str(view["full_log"]))
            elif tag == "field":
                got = view.get(name) if name else None
                ok = got is not None and user_search(value, str(got), re.I)
            elif tag == "decoded_as":
                ok = (view.get("decoder") or "") == value
            elif tag == "program_name":
                ok = sregex(value, str(view.get("process_name") or ""))
            elif tag in ("srcip", "dstip"):
                ok = (
                    (view.get(tag) or "") == value.lstrip("!")
                    if not value.startswith("!")
                    else (view.get(tag) or "") != value[1:]
                )
            if not ok:
                break
        if ok and rule.tests:
            fired.append(rule)
    return fired


# ---------- Suricata ----------

ACTIONS = {"alert", "pass", "drop", "reject", "rejectsrc", "rejectdst", "rejectboth"}
PROTOCOLS = {"tcp", "udp", "icmp", "ip", "http", "http1", "http2", "tls", "dns", "ssh", "smb", "ftp", "smtp", "any", "pkthdr"}  # fmt: skip
HEADER = re.compile(
    r"^(\w+)\s+(\S+)\s+(\S+)\s+(\S+)\s+(->|<>)\s+(\S+)\s+(\S+)\s+\((.*)\)\s*$", re.S
)
BUFFERS = {"http.uri": "http.url", "http_uri": "http.url", "http.user_agent": "http.user_agent", "http_user_agent": "http.user_agent",
           "http.method": "http.method", "http_method": "http.method", "http.host": "http.hostname", "http_host": "http.hostname",
           "dns.query": "dns.rrname", "dns_query": "dns.rrname", "tls.sni": "tls.sni", "tls_sni": "tls.sni"}  # fmt: skip
PORT_VARS = {
    "$HTTP_PORTS": {80, 8080, 8000, 8008, 8888},
    "$SSH_PORTS": {22},
    "$DNS_PORTS": {53},
}
SURICATA_EVALUATED = {"msg", "sid", "rev", "classtype", "content", "nocase", "pcre", "flow", "metadata", "reference", "priority", "target", "fast_pattern", *BUFFERS}  # fmt: skip


@dataclass
class SuricataRule:
    action: str
    protocol: str
    dest_port: str
    sid: int
    msg: str
    tests: list[
        tuple[str, str, bool, bool]
    ]  # (buffer field, needle or pattern, nocase, is_pcre)
    priority: int | None
    techniques: list[str]


def options_of(text: str) -> list[tuple[str, str | None]]:
    out, buf, quoted, i = [], "", False, 0
    while i < len(text):
        ch = text[i]
        if ch == "\\" and i + 1 < len(text):
            buf += text[i : i + 2]
            i += 2
            continue
        if ch == '"':
            quoted = not quoted
        if ch == ";" and not quoted:
            if buf.strip():
                key, _, value = buf.strip().partition(":")
                value = value.strip()
                # A quoted value is the whole value: `msg:"x" content:"y"` is two options missing a `;`.
                if value.startswith('"') and not re.fullmatch(
                    r'"(?:[^"\\]|\\.)*"', value
                ):
                    raise ValueError(
                        f"option {key.strip()}: text after the closing quote (missing ;?)"
                    )
                out.append((key.strip(), value if _ else None))
            buf = ""
        else:
            buf += ch
        i += 1
    if buf.strip():
        raise ValueError("an option is not closed with ;")
    if quoted:
        raise ValueError("unbalanced quotes")
    return out


def _hex_or_raw(m: re.Match) -> str:
    try:
        return bytes.fromhex(m[1].replace(" ", "")).decode("latin-1")
    except ValueError:
        return m[0]  # odd hex: kept as written, the check reports it


def unquote(value: str | None) -> str:
    value = (value or "").strip()
    if value.startswith('"') and value.endswith('"'):
        value = value[1:-1]
    value = re.sub(
        r"\|([0-9A-Fa-f ]+)\|",
        lambda m: _hex_or_raw(m),
        value,
    )
    return value.replace('\\"', '"').replace("\\;", ";").replace("\\\\", "\\")


def check_suricata(body: str) -> Checked:
    lines = [
        line.strip()
        for line in body.splitlines()
        if line.strip() and not line.strip().startswith("#")
    ]
    if len(lines) != 1:
        return Checked(
            "suricata",
            False,
            errors=["one signature per entry" if lines else "no signature"],
        )
    m = HEADER.match(lines[0])
    if not m:
        return Checked(
            "suricata",
            False,
            errors=["header: action proto src sport -> dst dport (options;)"],
        )
    action, protocol, _, _, _, _, dport, options = m.groups()
    out = Checked("suricata", True)
    if action not in ACTIONS:
        out.errors.append(f"action {action}")
    if protocol not in PROTOCOLS:
        out.errors.append(f"protocol {protocol}")
    try:
        opts = options_of(options)
    except ValueError as error:
        return Checked("suricata", False, errors=[str(error)])
    keys = [k for k, _ in opts]
    for needed in ("msg", "sid"):
        if needed not in keys:
            out.errors.append(f"no {needed}")
    if "rev" not in keys:
        out.warnings.append("no rev")
    sid_text = next((v for k, v in opts if k == "sid"), None) or ""
    sid = int(sid_text) if sid_text.isdigit() else 0
    if "sid" in keys and not sid:
        out.errors.append("sid must be a number")
    elif sid and not 1_000_000 <= sid <= 1_999_999:
        out.warnings.append("local signatures usually use sid 1000000-1999999")
    tests: list[tuple[str, str, bool, bool]] = []
    buffer = "payload"
    for key, value in opts:
        if key not in SURICATA_EVALUATED:
            out.unsupported.append(f"{key} is not evaluated offline")
        if key in BUFFERS and "." in key:
            # sticky buffer (Suricata 5+): applies to the contents that follow
            buffer = BUFFERS[key]
        elif key in BUFFERS:
            # legacy modifier (http_uri;) written after the content it changes
            if tests:
                tests[-1] = (BUFFERS[key], tests[-1][1], tests[-1][2], tests[-1][3])
        elif key == "content":
            negate = (value or "").lstrip().startswith("!")
            if negate:
                out.unsupported.append("negated content")
            tests.append(
                (buffer, unquote((value or "").lstrip("!").strip()), False, False)
            )
        elif key == "nocase" and tests:
            tests[-1] = (tests[-1][0], tests[-1][1], True, tests[-1][3])
        elif key == "pcre":
            raw = unquote(value)
            pm = re.fullmatch(r"/(.*)/([a-zA-Z]*)", raw, re.S)
            if not pm:
                out.errors.append("pcre must be /pattern/flags")
                continue
            try:
                sigma.safe_regex(pm[1])
            except sigma.RuleError:
                out.errors.append("unsafe or invalid pcre")
                continue
            tests.append((buffer, pm[1], "i" in pm[2], True))
    if not tests:
        out.warnings.append(
            "no content or pcre: the signature matches on the header only"
        )
    msg = unquote(next((v for k, v in opts if k == "msg"), ""))
    techniques = sorted(set(TECHNIQUE.findall(" ".join(v or "" for k, v in opts if k in ("metadata", "reference", "msg")))))  # fmt: skip
    priority = next(
        (int(v) for k, v in opts if k == "priority" and v and v.isdigit()), None
    )
    out.ok = not out.errors
    out.name, out.identifier = msg, str(sid or "")
    out.level = {1: "high", 2: "medium", 3: "low"}.get(priority or 0, "medium")
    out.techniques = techniques
    out.parsed = SuricataRule(
        action, protocol, dport, sid, msg, tests, priority, techniques
    )
    return out


def port_ok(spec: str, value) -> bool:
    if spec == "any":
        return True
    if value is None:
        return False
    if spec in PORT_VARS:
        return int(value) in PORT_VARS[spec]
    wanted = set()
    for part in spec.strip("[]").split(","):
        if ":" in part:
            low, high = part.split(":")
            if low.isdigit() and high.isdigit() and int(low) <= int(value) <= int(high):
                return True
        elif part.isdigit():
            wanted.add(int(part))
    return int(value) in wanted


def suricata_match(rule: SuricataRule, event: dict) -> bool:
    if event.get("event_origin") != "suricata" or event.get("kind") == "alert":
        return False
    app = (event.get("protocol") or "").lower()
    if rule.protocol in ("http", "http1", "http2", "tls", "dns") and not app.startswith(
        rule.protocol.rstrip("12")
    ):
        return False
    if not port_ok(rule.dest_port, event.get("dest_port")):
        return False
    for where, needle, nocase, is_pcre in rule.tests:
        text = str(event.get(where) or "") if where != "payload" else ""
        if where == "payload":
            return (
                False  # raw payload is not in EVE metadata: cannot be decided offline
            )
        if is_pcre:
            if not user_search(needle, text, re.I if nocase else 0):
                return False
        elif (needle.lower() not in text.lower()) if nocase else (needle not in text):
            return False
    return True


# ---------- Nazar correlation ----------


def check_correlation(body: str) -> Checked:
    try:
        rule = json.loads(body)
    except json.JSONDecodeError as error:
        return Checked("correlation", False, errors=[f"json: line {error.lineno}"])
    out = Checked("correlation", True)
    if (
        not isinstance(rule, dict)
        or not isinstance(rule.get("steps"), list)
        or not 2 <= len(rule["steps"]) <= 10
    ):
        return Checked("correlation", False, errors=["needs 2-10 steps"])
    if not isinstance(rule.get("title"), str) or not rule["title"].strip():
        out.errors.append("no title")
    window = rule.get("within_seconds")
    if not isinstance(window, int) or not 1 <= window <= 86400:
        out.errors.append("within_seconds must be 1-86400")
    if rule.get("same") is not None and (
        not isinstance(rule["same"], list)
        or any(f not in NAZAR_NAMES for f in rule["same"])
    ):
        out.errors.append("same: list of known fields")
    for n, step in enumerate(rule["steps"], 1):
        if (
            not isinstance(step, dict)
            or not step
            or any(not isinstance(v, str | int | list) for v in step.values())
        ):
            out.errors.append(f"step {n}: field conditions")
            continue
        unknown = [k for k in step if k.split("|")[0] not in NAZAR_NAMES]
        if unknown:
            out.warnings.append(f"step {n}: unknown fields {', '.join(unknown)}")
    out.ok = not out.errors
    out.name = str(rule.get("title") or "")
    out.identifier = str(rule.get("id") or "")
    out.level = rule.get("level") if rule.get("level") in sigma.LEVELS else "medium"
    out.techniques = sorted(
        {
            t
            for t in rule.get("techniques") or []
            if isinstance(t, str) and TECHNIQUE.fullmatch(t)
        }
    )
    out.parsed = rule
    return out


def step_matches(step: dict, event: dict) -> bool:
    for key, wanted in step.items():
        name, _, modifier = key.partition("|")
        got = event.get(name)
        if got is None:
            return False
        options = wanted if isinstance(wanted, list) else [wanted]
        text = str(got).lower()
        if modifier == "contains":
            ok = any(str(o).lower() in text for o in options)
        elif modifier == "startswith":
            ok = any(text.startswith(str(o).lower()) for o in options)
        else:
            ok = any(text == str(o).lower() for o in options)
        if not ok:
            return False
    return True


def correlate(rule: dict, events: list[dict]) -> list[list[dict]]:
    """Every chain of events that walks through the steps in order within the window, sharing the `same` fields."""
    from datetime import datetime

    def at(e):
        return (
            datetime.fromisoformat(e["source_timestamp"].replace("Z", "+00:00"))
            if e.get("source_timestamp")
            else None
        )

    timed = sorted((e for e in events if at(e)), key=at)
    chains, used = [], set()
    for start in timed:
        if start["evidence_id"] in used or not step_matches(rule["steps"][0], start):
            continue
        chain, t0 = [start], at(start)
        for step in rule["steps"][1:]:
            nxt = next((e for e in timed if at(e) >= at(chain[-1]) and e is not chain[-1] and e["evidence_id"] not in used
                        and (at(e) - t0).total_seconds() <= rule["within_seconds"] and step_matches(step, e)
                        and all(e.get(f) == start.get(f) for f in rule.get("same") or [])), None)  # fmt: skip
            if nxt is None:
                break
            chain.append(nxt)
        if len(chain) == len(rule["steps"]):
            chains.append(chain)
            used.update(e["evidence_id"] for e in chain)
    return chains


CHECKERS = {"sigma": check_sigma, "yara": check_yara, "wazuh": check_wazuh, "suricata": check_suricata, "correlation": check_correlation}  # fmt: skip


def check(kind: str, body: str) -> Checked:
    if kind not in CHECKERS:
        return Checked(kind, False, errors=["unknown format"])
    if len(body) > MAX_BODY:
        return Checked(kind, False, errors=["too large"])
    if "\x00" in body:
        return Checked(kind, False, errors=["NUL byte"])
    return CHECKERS[kind](body)


def matches(checked: Checked, event: dict) -> bool:
    """Whether one normalized event (flat) is matched by a rule. Correlation and YARA rules are not event rules."""
    if not checked.ok:
        return False
    if checked.format == "sigma":
        rule = checked.parsed
        return sigma_applies(rule, event) and rule.matches(sigma_view(event))
    if checked.format == "wazuh":
        return bool(wazuh_match(checked.parsed, event))
    if checked.format == "suricata":
        return suricata_match(checked.parsed, event)
    return False


def offline_commands(kind: str, file: str) -> list[str]:
    """Commands an engineer runs on an isolated lab host to confirm the offline result with the real tool."""
    return {
        "sigma": [f"sigma check {file}", f"sigma convert -t splunk -p <pipeline> {file}"],
        "yara": [f"yara -s {file} /tmp/nazar-lab/samples/"],
        "wazuh": [f"sudo cp {file} /var/ossec/etc/rules/nazar_lab_rules.xml  # a separate file: local_rules.xml stays untouched", "sudo /var/ossec/bin/wazuh-analysisd -t",
                  "sudo /var/ossec/bin/wazuh-logtest  # paste one fixture line per prompt"],
        "suricata": [f"sudo suricata -T -c /etc/suricata/suricata.yaml -S {file} -l /tmp/nazar-lab/suricata",
                     f"sudo suricata -c /etc/suricata/suricata.yaml -S {file} -r /tmp/nazar-lab/exercise.pcap -l /tmp/nazar-lab/suricata -k none"],
        "correlation": ["evaluated by Nazar only"],
    }.get(kind, [])  # fmt: skip
