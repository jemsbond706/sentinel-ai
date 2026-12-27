"""Integration engine and plugin format (`/engine`, `/ingest`).

A plugin is a declarative manifest: where records come from, how to read them and which field goes where. It holds no
code, so installing one can never run anything. Every plugin carries its own sample and expected result, and that test
runs before it is installed. Records arrive by webhook, by file or by a scheduled read; each is validated, normalized,
recognised when it is delivered twice, and counted.
"""

from __future__ import annotations

import csv
import hashlib
import io
import json
import re
import secrets
from datetime import UTC, datetime, timedelta
from functools import cache
from ipaddress import ip_address
from pathlib import Path
from typing import Annotated, Any, Literal
from uuid import UUID, uuid4
from xml.etree import ElementTree

import psycopg
from fastapi import APIRouter, Depends, Header, Request
from psycopg.types.json import Jsonb
from pydantic import Field, StringConstraints, ValidationError
from redis.exceptions import RedisError

from . import passport, vault, vulnerabilities
from .auth import BoundedBodyRoute, no_cache
from .common import Strict, Text, database, fail, log, now, one
from .credentials import digest
from .drivers import Http, SourceError, Target, allowed_address
from .inventory import Member
from .storage import connect_redis, narrow

ENGINE = 1
MAX_BODY = 1_000_000
MAX_ITEMS = 5000
PER_MINUTE = 300


class EngineRoute(BoundedBodyRoute):
    limit = 1_100_000


router = APIRouter(prefix="/engine", tags=["engine"], route_class=EngineRoute, dependencies=[Depends(no_cache)])  # fmt: skip
ingest_router = APIRouter(tags=["engine"], dependencies=[Depends(no_cache)])
CATEGORIES = ("network", "firewall", "endpoint", "siem", "edr", "ndr", "ids", "threat-intel", "monitoring", "database", "virtualization", "cloud", "assessment", "ai", "notification", "ticketing", "data-center")  # fmt: skip
Target_ = Literal["events", "assets", "indicators", "findings"]
SEVERITY = ("critical", "high", "medium", "low", "information")


# ---------- manifest ----------


class Rule(Strict):
    path: Text(200) | None = None
    first: Annotated[list[Text(200, 1)], Field(max_length=6)] | None = None
    join: Annotated[list[Text(200, 1)], Field(max_length=6)] | None = None
    value: Text(200) | None = None
    map: dict[Text(80), Text(80)] | None = None
    ranges: Annotated[list[tuple[float, Text(40)]], Field(max_length=10)] | None = None
    cut: Text(3, 1) | None = None
    default: Text(80) | None = None


class Only(Strict):
    path: Text(200, 1)
    equals: Text(200, 1) = Field(alias="is")


class Setting(Strict):
    key: Annotated[str, StringConstraints(pattern=r"^[a-z_]{1,30}$")]
    type: Literal["host", "port", "choice", "path", "text"]
    required: bool = False
    options: list[Text(40, 1)] | None = None


class RequestShape(Strict):
    path: Text(300, 1)
    auth: Annotated[str, StringConstraints(pattern=r"^(basic|token|bearer|none|header:[A-Za-z-]{1,40})$")]  # fmt: skip
    params: dict[Text(40, 1), Text(200)] = {}
    accept: Annotated[str, StringConstraints(pattern=r"^[\w./+;= -]{1,100}$")] | None = None  # fmt: skip


class Sample(Strict):
    sample: Any
    expect: dict[str, Any]


class Manifest(Strict):
    id: Annotated[str, StringConstraints(pattern=r"^[a-z0-9][a-z0-9.-]{2,60}$")]
    name: Text(80, 1)
    version: Annotated[str, StringConstraints(pattern=r"^\d{1,4}\.\d{1,4}\.\d{1,4}$")]
    publisher: Text(80, 1)
    nazar: Annotated[int, Field(ge=1, le=999)]
    type: Literal["data-source"]
    category: Literal[CATEGORIES]
    docs: Text(1000, 1)
    mode: Literal["webhook", "pull", "file"]
    format: Literal["json", "ndjson", "csv", "xml", "cef", "leef", "stix"]
    items: Text(200) = ""
    only: Only | None = None
    target: Target_
    permissions: list[Literal["events.write", "assets.write", "indicators.write", "findings.write"]]  # fmt: skip
    settings: Annotated[list[Setting], Field(max_length=10)] = []
    request: RequestShape | None = None
    map: dict[Annotated[str, StringConstraints(pattern=r"^[a-z_0-9]{1,30}$")], Rule]
    test: Sample


def check_manifest(value: dict) -> Manifest:
    try:
        m = Manifest.model_validate(value)
    except ValidationError as error:
        where = ".".join(str(x) for x in error.errors()[0]["loc"])
        raise fail(422, "manifest_invalid", where=where[:120]) from error
    if m.permissions != [f"{m.target}.write"]:
        raise fail(422, "manifest_invalid", where="permissions")
    if (m.mode == "pull") != (m.request is not None):
        raise fail(422, "manifest_invalid", where="request")
    if m.nazar > ENGINE:
        raise fail(409, "unsupported_version", needs=m.nazar, has=ENGINE)
    problem = self_test(m)
    if problem:
        raise fail(422, "plugin_test_failed", where=problem)
    return m


def self_test(m: Manifest) -> str | None:
    """The plugin's own sample must give what the plugin promises. Returns what differs, or None."""
    sample = m.test.sample if isinstance(m.test.sample, str) else json.dumps(m.test.sample)  # fmt: skip
    try:
        rows = [normalize(m, x) for x in read(m, sample)]
    except Rejected as error:
        return error.code
    if not rows:
        return "no records"
    for key, wanted in m.test.expect.items():
        if rows[0].get(key) != wanted:
            return key
    return None


@cache
def builtin() -> dict[str, Manifest]:
    out = {}
    for file in sorted(Path(__file__).with_name("plugins").glob("*.json")):
        m = check_manifest(json.loads(file.read_text("utf-8")))
        out[m.id] = m
    return out


def plugins(c, org_id) -> dict[str, dict]:
    out = {k: {"manifest": m, "builtin": True, "enabled": True, "previous": None} for k, m in builtin().items()}  # fmt: skip
    for r in c.execute("SELECT * FROM org_plugins WHERE org_id = %s", (org_id,)):
        out[r["plugin_id"]] = {
            "manifest": Manifest.model_validate(r["manifest"]),
            "builtin": False,
            "enabled": r["enabled"],
            "previous": (r["previous"] or {}).get("version"),
        }
    return out


# ---------- reading ----------


class Rejected(ValueError):
    def __init__(self, code: str):
        super().__init__(code)
        self.code = code


STEP = re.compile(r"((?:[^.\[\]\\]|\\.)+)((?:\[\d*\])*)")


def dig(value, path: str):
    """`a.b[0].c`; a backslash keeps a dot inside a name. A missing step gives None."""
    for name, indexes in STEP.findall(path):
        name = name.replace("\\.", ".")
        value = value.get(name) if isinstance(value, dict) else None
        for index in re.findall(r"\[(\d+)\]", indexes):
            value = value[int(index)] if isinstance(value, list) and int(index) < len(value) else None  # fmt: skip
    return value


def spread(value, path: str) -> list:
    """`a[].b[]` -> every inner element."""
    if not path:
        return value if isinstance(value, list) else [value]
    items = [value]
    for part in path.split("."):
        name, many = part.removesuffix("[]"), part.endswith("[]")
        nested = [x.get(name) for x in items if isinstance(x, dict)]
        items = [y for x in nested if isinstance(x, list) for y in x] if many else [x for x in nested if x is not None]  # fmt: skip
    return items


def unescape(text: str) -> str:
    return re.sub(r"\\(.)", lambda m: "\n" if m[1] == "n" else m[1], text)


def extension(text: str) -> dict:
    """CEF key=value pairs, where a value may contain spaces."""
    marks = list(re.finditer(r"(?:^|\s)([\w.]+)=", text))
    return {
        m[1]: unescape(text[m.end() : marks[i + 1].start() if i + 1 < len(marks) else None].strip())
        for i, m in enumerate(marks)
    }  # fmt: skip


def header(line: str, name: str, count: int) -> list[str]:
    at = line.find(name)
    if at < 0:
        raise Rejected("not_" + name[:-1].lower())
    parts = re.split(r"(?<!\\)\|", line[at + len(name) :], maxsplit=count)
    if len(parts) <= count - 1:
        raise Rejected("bad_header")
    return parts


def tree(node) -> Any:
    children = list(node)
    if not children:
        return (node.text or "").strip()
    out: dict = {}
    for child in children:
        out.setdefault(child.tag.split("}")[-1], []).append(tree(child))
    return {k: v[0] if len(v) == 1 else v for k, v in out.items()}


PATTERN = re.compile(r"\[\s*(ipv4-addr:value|ipv6-addr:value|domain-name:value|url:value|file:hashes\.(?:'?[\w-]+'?))\s*=\s*'([^']{1,500})'\s*\]\Z")  # fmt: skip


def read(m: Manifest, body: str) -> list[dict]:
    """The records in a body. Raises Rejected when the body itself cannot be read."""
    try:
        if m.format in ("json", "stix"):
            rows = spread(json.loads(body), m.items)
        elif m.format == "ndjson":
            text = body.strip()
            rows = json.loads(text) if text.startswith("[") else [json.loads(x) for x in text.splitlines() if x.strip()]  # fmt: skip
        elif m.format == "csv":
            reader = csv.DictReader(io.StringIO(body.lstrip("\ufeff")))
            rows = [{(k or "").strip().lower(): v for k, v in r.items()} for r in reader]  # fmt: skip
        elif m.format == "xml":
            if re.search(r"<!(DOCTYPE|ENTITY)", body, re.I):
                raise Rejected("xml_doctype")
            root = tree(ElementTree.fromstring(body))
            rows = spread({k: v if isinstance(v, list) else [v] for k, v in root.items()} if isinstance(root, dict) else {}, m.items)  # fmt: skip
        else:
            rows = []
            for line in body.splitlines():
                if not line.strip():
                    continue
                if m.format == "cef":
                    p = header(line, "CEF:", 7)
                    rows.append({**extension(p[7] if len(p) > 7 else ""), "_vendor": unescape(p[1]), "_name": unescape(p[5]), "_severity": p[6].strip()})  # fmt: skip
                else:
                    two = "LEEF:2" in line
                    p = header(line, "LEEF:", 6 if two else 5)
                    mark = "\t"
                    if two:
                        given = p[5].strip()
                        mark = chr(int(given[-2:], 16)) if re.fullmatch(r"(0x|x)[0-9a-fA-F]{2}", given) else given or "\t"  # fmt: skip
                    pairs = (x.split("=", 1) for x in p[-1].split(mark) if "=" in x)
                    rows.append({**{k.strip(): v for k, v in pairs}, "_vendor": p[1], "_name": p[4]})  # fmt: skip
    except Rejected:
        raise
    except (ValueError, ElementTree.ParseError, RecursionError, IndexError) as error:
        raise Rejected("unreadable") from error
    if len(rows) > MAX_ITEMS:
        raise Rejected("too_many")
    if m.format == "stix":
        for r in rows:
            got = PATTERN.match(str(r.get("pattern", "")).strip()) if isinstance(r, dict) else None  # fmt: skip
            if got:
                r["_value"] = got[2]
                r["_kind"] = "ip" if "addr" in got[1] else "domain" if "domain" in got[1] else "url" if got[1].startswith("url") else "hash"  # fmt: skip
    if m.only:
        rows = [r for r in rows if isinstance(r, dict) and str(dig(r, m.only.path)) == m.only.equals]  # fmt: skip
    return rows


def pick(rule: Rule, item: dict):
    if rule.value is not None:
        return rule.value
    if rule.join:
        parts = [dig(item, p) for p in rule.join]
        return "|".join(str(p) for p in parts) if any(p is not None for p in parts) else None  # fmt: skip
    paths = rule.first or ([rule.path] if rule.path else [])
    got = next((v for v in (dig(item, p) for p in paths) if v not in (None, "")), None)
    if got is None or isinstance(got, dict | list):
        return rule.default
    if rule.cut:
        got = str(got).split(rule.cut)[0]
    if rule.map and str(got) in rule.map:
        return rule.map[str(got)]
    if rule.ranges:
        try:
            number = float(got)
            return next((name for floor, name in rule.ranges if number >= floor), rule.default)  # fmt: skip
        except ValueError:
            return rule.default
    return rule.default if rule.map else got


def moment(value) -> datetime:
    text = str(value).strip()
    try:
        if re.fullmatch(r"\d{9,20}(\.\d+)?", text):
            number = float(text)
            while number > 1e11:  # milliseconds, microseconds or nanoseconds
                number /= 1000
            return datetime.fromtimestamp(number, UTC)
        got = datetime.fromisoformat(re.sub(r"([+-]\d{2})(\d{2})$", r"\1:\2", text))
        return got if got.tzinfo else got.replace(tzinfo=UTC)
    except (ValueError, OverflowError, OSError) as error:
        raise Rejected("bad_time") from error


LENGTHS = {"name": 200, "subject": 120, "device": 120, "action": 60, "vendor": 60, "category": 40, "message": 500, "title": 200, "label": 200, "model": 120, "location": 120, "serial": 120, "hostname": 120, "cloud_id": 200, "description": 4000, "remediation": 4000, "value": 500}  # fmt: skip


def address(value) -> str:
    try:
        return str(ip_address(str(value).strip().split("%")[0]))
    except ValueError as error:
        raise Rejected("bad_address") from error


def normalize(m: Manifest, item) -> dict:
    """One record in Nazar's own shape, or Rejected with the reason."""
    if not isinstance(item, dict):
        raise Rejected("not_a_record")
    out = {k: pick(rule, item) for k, rule in m.map.items()}
    for key, value in out.items():
        if key in LENGTHS and value is not None:
            out[key] = re.sub(r"[\x00-\x08\x0b-\x1f\x7f]", " ", str(value)).strip()[: LENGTHS[key]] or None  # fmt: skip
        if key in ("src_ip", "dst_ip", "ip") and value is not None:
            out[key] = address(value)
        if key in ("src_port", "dst_port") and value is not None:
            if not str(value).isdigit() or int(value) > 65535:
                raise Rejected("bad_port")
            out[key] = int(value)
        if key in ("time", "valid_until") and value is not None:
            out[key] = moment(value)
    if "severity" in out and out["severity"] not in SEVERITY:
        out["severity"] = "information"
    need = {"events": ("name",), "assets": ("name",), "indicators": ("kind", "value"), "findings": ("title",)}[m.target]  # fmt: skip
    for key in need:
        if not out.get(key):
            raise Rejected(f"no_{key}")
    if m.target == "indicators":
        if out["kind"] not in ("ip", "domain", "hash", "url"):
            raise Rejected("bad_kind")
        if out["kind"] == "ip":
            out["value"] = address(out["value"])
        elif out["kind"] != "url":
            out["value"] = out["value"].lower()
    return out


# ---------- storing ----------


def store_event(c, row: dict, r: dict, raw: str) -> str:
    seen = now()
    at = r.get("time") or seen
    if at > seen + timedelta(days=1) or at < seen - timedelta(days=400):
        raise Rejected("time_out_of_range")
    origin = hashlib.sha256((str(r["id"]) if r.get("id") else raw).encode()).hexdigest()
    family = r.get("family") if r.get("family") in ("attack", "system") else "system"
    got = c.execute(
        """INSERT INTO security_events (org_id, connector_id, origin, received_at, occurred_at, family, vendor, category, state, severity, name, subject, device,
               src_ip, dst_ip, src_port, dst_port, action, message)
           VALUES (%s, %s, %s, now(), %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
           ON CONFLICT (org_id, connector_id, origin) WHERE origin IS NOT NULL DO NOTHING""",
        (row["org_id"], row["id"], origin, at, family, r.get("vendor"), r.get("category") or "other", r.get("state"), r.get("severity") or "information", r["name"],
         r.get("subject"), r.get("device"), r.get("src_ip"), r.get("dst_ip"), r.get("src_port"), r.get("dst_port"), r.get("action"), r.get("message") or ""),
    )  # fmt: skip
    return "stored" if got.rowcount else "duplicates"


def store_asset(c, row: dict, r: dict, _raw: str) -> str:
    """Known device -> its identifiers and empty facts are filled in. Unknown -> a new device when it has an address."""
    org, source = row["org_id"], row["name"]
    ids = {k: r.get(k) for k in ("serial", "mac", "cloud_id")}
    try:
        asset, why = passport.resolve(c, org, {**ids, "ip": r.get("ip") or ""})
    except ValueError as error:
        raise Rejected("bad_identifier") from error
    if why == "conflict":
        raise Rejected("identity_conflict")
    if not asset and not r.get("ip"):
        same = c.execute("SELECT id FROM assets WHERE org_id = %s AND lower(name) = lower(%s) LIMIT 2", (org, r["name"])).fetchall()  # fmt: skip
        if len(same) != 1:
            raise Rejected("no_address")
        asset = same[0]["id"]
    result = "duplicates"
    if not asset:
        asset, result = uuid4(), "stored"
        c.execute(
            "INSERT INTO assets (org_id, id, name, address, kind) VALUES (%s, %s, %s, %s, %s)",
            (org, asset, r["name"][:120], r["ip"], r.get("kind") if r.get("kind") in ("server", "router", "switch", "firewall", "vm") else "other"),
        )  # fmt: skip
        c.execute("INSERT INTO asset_events (org_id, asset_id, actor_id, action, name, address) VALUES (%s, %s, %s, 'created', %s, %s)", (org, asset, row["created_by"], r["name"][:120], r["ip"]))  # fmt: skip
    for kind, value in {**ids, "hostname": r.get("hostname")}.items():
        if value:
            passport.remember(c, org, asset, kind, value, source)
    c.execute(
        """INSERT INTO asset_details (org_id, asset_id, model, location) VALUES (%s, %s, %s, %s) ON CONFLICT (org_id, asset_id) DO UPDATE
           SET model = coalesce(asset_details.model, EXCLUDED.model), location = coalesce(asset_details.location, EXCLUDED.location)""",
        (org, asset, r.get("model"), r.get("location")),
    )
    return result


def store_indicator(c, row: dict, r: dict, _raw: str) -> str:
    confidence = r.get("confidence")
    confidence = int(float(confidence)) if re.fullmatch(r"\d{1,3}(\.\d+)?", str(confidence)) and float(confidence) <= 100 else None  # fmt: skip
    got = c.execute(
        """INSERT INTO org_indicators (org_id, kind, value, label, confidence, connector_id, valid_until) VALUES (%s, %s, %s, %s, %s, %s, %s)
           ON CONFLICT (org_id, kind, value) DO UPDATE SET last_seen = now(), label = EXCLUDED.label, confidence = EXCLUDED.confidence, valid_until = EXCLUDED.valid_until
           RETURNING (xmax = 0) AS fresh""",
        (row["org_id"], r["kind"], r["value"], r.get("label") or "", confidence, row["id"], r.get("valid_until")),
    ).fetchone()  # fmt: skip
    return "stored" if got["fresh"] else "duplicates"


class Robot:
    """Who a connector's findings are recorded for: the person who set the connector up."""

    def __init__(self, row: dict):
        self.org_id, self.actor_id = row["org_id"], row["created_by"]


def store_finding(c, row: dict, r: dict, _raw: str) -> str:
    cve = str(r.get("cve") or "").upper()
    with c.connection.cursor(row_factory=psycopg.rows.tuple_row) as plain:
        _, seen = vulnerabilities.record(
            plain, Robot(row), title=r["title"][:200], description=r.get("description") or "", remediation=r.get("remediation") or "",
            severity=r.get("severity") or "information", cvss=None, cvss_vector=None, cves=[cve] if re.fullmatch(r"CVE-\d{4}-\d{4,7}", cve) else [],
            cwe=None, asset_id=None, source=SOURCE,
        )  # fmt: skip
    return "duplicates" if seen else "stored"


SOURCE = "import"
STORE = {"events": store_event, "assets": store_asset, "indicators": store_indicator, "findings": store_finding}  # fmt: skip


def take(row: dict, m: Manifest, body: str) -> dict:
    """Read, normalize and store one delivery. A bad record is counted and named, the good ones are kept."""
    try:
        items = read(m, body)
    except Rejected as error:
        remember(row, {"received": 0, "stored": 0, "duplicates": 0, "rejected": 1}, error.code)  # fmt: skip
        raise fail(422, "unreadable", where=error.code) from error
    count = {"received": len(items), "stored": 0, "duplicates": 0, "rejected": 0}
    reasons: dict[str, int] = {}

    def work(c):
        for item in items:
            try:
                got = normalize(m, item)
                with c.connection.transaction():
                    count[STORE[m.target](c, row, got, json.dumps(item, sort_keys=True, default=str))] += 1  # fmt: skip
            except Rejected as error:
                count["rejected"] += 1
                reasons[error.code] = reasons.get(error.code, 0) + 1
            except psycopg.IntegrityError:
                count["rejected"] += 1
                reasons["conflict"] = reasons.get("conflict", 0) + 1

    database(work)
    remember(row, count, None, reasons)
    return {**count, "reasons": reasons}


def remember(row: dict, count: dict, error: str | None, reasons: dict | None = None) -> None:  # fmt: skip
    """Statistics and the next try. Failures wait longer each time: 1, 2, 4 ... 60 minutes."""

    def work(c):
        c.execute(
            """UPDATE connectors SET last_try_at = now(), last_ok_at = CASE WHEN %(e)s::text IS NULL THEN now() ELSE last_ok_at END, last_error = %(e)s,
                 failures = CASE WHEN %(e)s::text IS NULL THEN 0 ELSE failures + 1 END,
                 next_try_at = now() + CASE WHEN %(e)s::text IS NULL THEN make_interval(mins => interval_minutes) ELSE make_interval(mins => least(60, power(2, least(failures, 6))::int)) END,
                 received = received + %(received)s, stored = stored + %(stored)s, duplicates = duplicates + %(duplicates)s, rejected = rejected + %(rejected)s
               WHERE org_id = %(o)s AND id = %(i)s""",
            {**count, "e": error, "o": row["org_id"], "i": row["id"]},
        )
        c.execute(
            "INSERT INTO connector_log (org_id, connector_id, action, ok, detail) VALUES (%s, %s, 'sync', %s, %s)",
            (row["org_id"], row["id"], error is None, Jsonb({**count, **({"error": error} if error else {}), "reasons": reasons or {}})),
        )  # fmt: skip
        c.execute(
            "DELETE FROM connector_log WHERE org_id = %(o)s AND connector_id = %(i)s AND action = 'sync' AND id < (SELECT min(id) FROM (SELECT id FROM connector_log WHERE org_id = %(o)s AND connector_id = %(i)s ORDER BY id DESC LIMIT 500) x)",
            {"o": row["org_id"], "i": row["id"]},
        )

    database(work)


# ---------- pulling ----------


def bound(row: dict) -> str:
    return f"connector:{row['org_id']}:{row['id']}"


def fetch(row: dict, m: Manifest) -> str:
    s, shape = row["settings"], m.request
    host, port = s["host"], int(s["port"])
    where = allowed_address(host, port)
    try:
        secret = vault.unseal(row["secret"], bound(row)) if row["secret"] else ""
    except vault.VaultError as error:
        raise SourceError(error.code) from error
    path = re.sub(r"\{(\w+)\}", lambda k: str(s.get(k[1], "")), shape.path)
    client, headers = Http(), {"Accept": shape.accept or "application/json"}
    client.auth = shape.auth if shape.auth in ("basic", "token", "bearer") else "none"
    if shape.auth.startswith("header:"):
        headers[shape.auth[7:]] = secret
    target = Target(host, where, port, username=s.get("username", ""), secret=secret, tls=s["tls"], query_timeout=20)  # fmt: skip
    answer = client.request(target, "GET", path, headers=headers, params=shape.params)
    return answer.text


def synchronize(row: dict, m: Manifest) -> dict:
    try:
        body = fetch(row, m)
    except SourceError as error:
        remember(row, {"received": 0, "stored": 0, "duplicates": 0, "rejected": 0}, error.code)  # fmt: skip
        return {"error": error.code}
    return take(row, m, body)


def due() -> int:
    """Called by the worker: every enabled pull connector whose time has come. Returns how many were tried."""
    with_time = database(
        lambda c: c.execute(
            """UPDATE connectors SET next_try_at = now() + interval '2 minutes' WHERE (org_id, id) IN (SELECT org_id, id FROM connectors
                 WHERE enabled AND token_hash IS NULL AND settings ? 'host' AND (next_try_at IS NULL OR next_try_at <= now()) ORDER BY next_try_at NULLS FIRST LIMIT 20 FOR UPDATE SKIP LOCKED)
               RETURNING *"""
        ).fetchall()
    )
    for row in with_time:
        found = database(lambda c, row=row: plugins(c, row["org_id"])).get(row["plugin_id"])  # fmt: skip
        if found and found["enabled"]:
            try:
                synchronize(row, found["manifest"])
            except Exception:  # noqa: BLE001 - one bad source must not stop the others; it is already recorded
                continue
    return len(with_time)


# ---------- API ----------


def state(row: dict, known: dict[str, dict]) -> str:
    plugin = known.get(row["plugin_id"])
    if plugin is None or plugin["manifest"].nazar > ENGINE:
        return "unsupported_version"
    if not row["enabled"] or not plugin["enabled"]:
        return "disconnected"
    code = row["last_error"]
    if code:
        return {"auth_failed": "auth_failed", "permission_denied": "permission_denied", "rate_limited": "rate_limited", "address_not_allowed": "not_configured",
            "no_allowed_networks": "not_configured", "secret_key_missing": "not_configured"}.get(code, "degraded" if row["last_ok_at"] else "disconnected")  # fmt: skip
    if row["last_ok_at"] is None:
        return "not_configured"
    quiet = timedelta(hours=24) if row["token_hash"] else timedelta(minutes=3 * row["interval_minutes"])  # fmt: skip
    if plugin["manifest"].mode != "file" and now() - row["last_ok_at"] > quiet:
        return "stale"
    return "connected"


@router.get("")
def overview(member: Member) -> dict:
    def work(c):
        known = plugins(c, member.org_id)
        rows = c.execute(
            "SELECT * FROM connectors WHERE org_id = %s ORDER BY name", (member.org_id,)
        ).fetchall()
        used: dict = {}
        for r in rows:
            used[r["plugin_id"]] = used.get(r["plugin_id"], 0) + 1
        return {
            "plugins": [
                {**p["manifest"].model_dump(include={"id", "name", "version", "publisher", "category", "docs", "mode", "format", "target", "permissions", "settings", "nazar"}),
                 "auth": p["manifest"].request.auth if p["manifest"].request else None, "builtin": p["builtin"], "enabled": p["enabled"], "previous": p["previous"], "used": used.get(k, 0)}
                for k, p in known.items()
            ],
            "connectors": [
                {**{k: r[k] for k in ("id", "plugin_id", "name", "settings", "enabled", "interval_minutes", "last_try_at", "last_ok_at", "last_error", "failures", "next_try_at", "received", "stored", "duplicates", "rejected", "created_at")},
                 "status": state(r, known), "has_secret": r["secret"] is not None, "mode": known[r["plugin_id"]]["manifest"].mode if r["plugin_id"] in known else None}
                for r in rows
            ],
            "engine": ENGINE, "secrets_ready": vault.ready(), "can_configure": member.can("datasources", "configure"), "can_delete": member.can("datasources", "delete"),
        }  # fmt: skip

    return database(work)


class ConnectorInput(Strict):
    plugin_id: Text(64, 1)
    name: Text(80, 1)
    settings: dict[Text(30, 1), Text(300)] = {}
    secret: Text(2000) | None = None
    interval_minutes: Annotated[int, Field(ge=1, le=1440)] = 15


def clean_settings(m: Manifest, given: dict[str, str]) -> dict:
    out = {}
    for s in m.settings:
        value = given.get(s.key, "")
        if not value:
            if s.required:
                raise fail(422, "setting_missing", field=s.key)
            continue
        good = {
            "host": lambda v: re.fullmatch(r"[A-Za-z0-9._:-]{1,253}", v),
            "port": lambda v: v.isdigit() and 0 < int(v) < 65536,
            "choice": lambda v, s=s: v in (s.options or ()),
            "path": lambda v: re.fullmatch(r"/[\w/.~-]{0,250}", v) and ".." not in v,
            "text": lambda v: v.isprintable(),
        }[s.type](value)
        if not good:
            raise fail(422, "setting_invalid", field=s.key)
        out[s.key] = value
    return out


def note(c, member, connector_id, action: str, **detail) -> None:
    c.execute(
        "INSERT INTO connector_log (org_id, connector_id, actor_id, action, ok, detail) VALUES (%s, %s, %s, %s, true, %s)",
        (member.org_id, connector_id, member.actor_id, action, Jsonb(detail)),
    )


@router.post("/connectors", status_code=201)
def create(payload: ConnectorInput, member: Member) -> dict:
    new = uuid4()
    token = secrets.token_urlsafe(32)

    def work(c):
        plugin = plugins(c, member.org_id).get(payload.plugin_id)
        if not plugin or not plugin["enabled"]:
            raise fail(404, "plugin_not_found")
        m = plugin["manifest"]
        if c.execute("SELECT 1 FROM connectors WHERE org_id = %s AND lower(name) = lower(%s)", (member.org_id, payload.name)).fetchone():  # fmt: skip
            raise fail(409, "name_taken")
        settings = clean_settings(m, payload.settings)
        sealed = None
        if payload.secret:
            try:
                sealed = vault.seal(payload.secret, f"connector:{member.org_id}:{new}")
            except vault.VaultError as error:
                raise fail(409, error.code) from error
        c.execute(
            "INSERT INTO connectors (org_id, id, plugin_id, name, settings, secret, token_hash, interval_minutes, created_by) VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)",
            (member.org_id, new, m.id, payload.name, Jsonb(settings), sealed, digest(token) if m.mode == "webhook" else None, payload.interval_minutes, member.actor_id),
        )  # fmt: skip
        note(c, member, new, "created")
        return m

    m = database(work)
    log(member, "security", "connector.created", payload.name, level="security", plugin=m.id)  # fmt: skip
    # The delivery token is shown once; only its hash is stored.
    return {"id": new, "token": token if m.mode == "webhook" else None, "path": f"/ingest/{new}" if m.mode == "webhook" else None}  # fmt: skip


def own(c, member, connector_id: UUID) -> tuple[dict, Manifest]:
    row = one(c, "connectors", member.org_id, connector_id)
    plugin = plugins(c, member.org_id).get(row["plugin_id"])
    if not plugin:
        raise fail(409, "plugin_not_found")
    return row, plugin["manifest"]


@router.post("/connectors/{connector_id}/test")
def test(connector_id: UUID, member: Member) -> dict:
    """A real read without storing anything."""
    row, m = database(lambda c: own(c, member, connector_id))
    if m.mode != "pull":
        raise fail(409, "nothing_to_test")
    try:
        items = read(m, fetch(row, m))
    except SourceError as error:
        return {"ok": False, "error": error.code}
    except Rejected as error:
        return {"ok": False, "error": error.code}
    good, reasons = 0, {}
    for item in items:
        try:
            normalize(m, item)
            good += 1
        except Rejected as error:
            reasons[error.code] = reasons.get(error.code, 0) + 1
    return {"ok": True, "found": len(items), "usable": good, "reasons": reasons}


@router.post("/connectors/{connector_id}/sync")
def sync(connector_id: UUID, member: Member) -> dict:
    row, m = database(lambda c: own(c, member, connector_id))
    if m.mode != "pull":
        raise fail(409, "nothing_to_test")
    if not row["enabled"]:
        raise fail(409, "disabled")
    return synchronize(row, m)


class FileInput(Strict):
    content: Annotated[str, StringConstraints(min_length=1, max_length=MAX_BODY, strip_whitespace=False)]  # fmt: skip


@router.post("/connectors/{connector_id}/file")
def upload(connector_id: UUID, payload: FileInput, member: Member) -> dict:
    row, m = database(lambda c: own(c, member, connector_id))
    if m.mode != "file":
        raise fail(409, "not_a_file_connector")
    return take(row, m, payload.content)


class Switch(Strict):
    enabled: bool


@router.put("/connectors/{connector_id}/enabled", status_code=204)
def enable(connector_id: UUID, payload: Switch, member: Member) -> None:
    def work(c):
        one(c, "connectors", member.org_id, connector_id, lock=True)
        c.execute("UPDATE connectors SET enabled = %s, next_try_at = NULL WHERE org_id = %s AND id = %s", (payload.enabled, member.org_id, connector_id))  # fmt: skip
        note(c, member, connector_id, "enabled" if payload.enabled else "disabled")

    database(work)


@router.post("/connectors/{connector_id}/token")
def rotate(connector_id: UUID, member: Member) -> dict:
    token = secrets.token_urlsafe(32)

    def work(c):
        row = one(c, "connectors", member.org_id, connector_id, lock=True)
        if not row["token_hash"]:
            raise fail(409, "nothing_to_test")
        c.execute("UPDATE connectors SET token_hash = %s WHERE org_id = %s AND id = %s", (digest(token), member.org_id, connector_id))  # fmt: skip
        note(c, member, connector_id, "token_changed")

    database(work)
    log(member, "security", "connector.token", "Delivery token replaced", level="security")  # fmt: skip
    return {"token": token, "path": f"/ingest/{connector_id}"}


@router.delete("/connectors/{connector_id}", status_code=204)
def remove(connector_id: UUID, member: Member) -> None:
    """Removes the connection and its log. The events, devices and indicators it brought stay."""

    def work(c):
        row = one(c, "connectors", member.org_id, connector_id, lock=True)
        c.execute("DELETE FROM connectors WHERE org_id = %s AND id = %s", (member.org_id, connector_id))  # fmt: skip
        return row["name"]

    log(member, "security", "connector.deleted", database(work), level="security")


@router.get("/connectors/{connector_id}/log")
def history(connector_id: UUID, member: Member) -> dict:
    def work(c):
        one(c, "connectors", member.org_id, connector_id)
        return c.execute(
            "SELECT l.at, l.action, l.ok, l.detail, u.username AS actor FROM connector_log l LEFT JOIN local_accounts u ON u.id = l.actor_id WHERE l.org_id = %s AND l.connector_id = %s ORDER BY l.id DESC LIMIT 100",
            (member.org_id, connector_id),
        ).fetchall()

    return {"log": database(work)}


class PluginInput(Strict):
    manifest: dict[str, Any]


@router.post("/plugins")
def install(payload: PluginInput, member: Member) -> dict:
    """Install or update. Built-in ids are reserved, so nobody can pass a manifest off as Nazar's own."""
    if len(json.dumps(payload.manifest)) > 60_000:
        raise fail(413, "too_large")
    m = check_manifest(payload.manifest)
    if m.id.startswith("nazar.") or m.publisher.strip().lower() == "nazar":
        raise fail(409, "reserved_id")
    body = m.model_dump(by_alias=True, exclude_none=True)

    def work(c):
        old = c.execute("SELECT version, manifest FROM org_plugins WHERE org_id = %s AND plugin_id = %s FOR UPDATE", (member.org_id, m.id)).fetchone()  # fmt: skip
        if old and tuple(map(int, old["version"].split("."))) >= tuple(map(int, m.version.split("."))):  # fmt: skip
            raise fail(409, "version_not_newer", has=old["version"])
        c.execute(
            """INSERT INTO org_plugins (org_id, plugin_id, version, manifest, installed_by) VALUES (%s, %s, %s, %s, %s) ON CONFLICT (org_id, plugin_id)
               DO UPDATE SET previous = org_plugins.manifest, version = EXCLUDED.version, manifest = EXCLUDED.manifest, installed_by = EXCLUDED.installed_by, installed_at = now()""",
            (member.org_id, m.id, m.version, Jsonb(body), member.actor_id),
        )
        return "updated" if old else "installed"

    done = database(work)
    log(member, "security", f"plugin.{done}", f"{m.name} {m.version}", level="security", publisher=m.publisher)  # fmt: skip
    return {"id": m.id, "version": m.version, "result": done, "sha256": hashlib.sha256(json.dumps(body, sort_keys=True).encode()).hexdigest()}  # fmt: skip


class PluginAction(Strict):
    action: Literal["enable", "disable", "rollback", "uninstall"]


@router.post("/plugins/{plugin_id}/action", status_code=204)
def act(plugin_id: str, payload: PluginAction, member: Member) -> None:
    def work(c):
        row = c.execute("SELECT * FROM org_plugins WHERE org_id = %s AND plugin_id = %s FOR UPDATE", (member.org_id, plugin_id)).fetchone()  # fmt: skip
        if not row:
            raise fail(404, "plugin_not_found")
        key = (member.org_id, plugin_id)
        if payload.action in ("enable", "disable"):
            c.execute("UPDATE org_plugins SET enabled = %s WHERE org_id = %s AND plugin_id = %s", (payload.action == "enable", *key))  # fmt: skip
        elif payload.action == "rollback":
            if not row["previous"]:
                raise fail(409, "no_previous")
            c.execute("UPDATE org_plugins SET manifest = previous, version = previous->>'version', previous = NULL WHERE org_id = %s AND plugin_id = %s", key)  # fmt: skip
        else:
            if c.execute("SELECT 1 FROM connectors WHERE org_id = %s AND plugin_id = %s", key).fetchone():  # fmt: skip
                raise fail(409, "in_use")
            c.execute("DELETE FROM org_plugins WHERE org_id = %s AND plugin_id = %s", key)  # fmt: skip

    database(work)
    log(member, "security", f"plugin.{payload.action}", plugin_id, level="security")


@ingest_router.post("/ingest/{connector_id}", status_code=202)
async def ingest(connector_id: UUID, request: Request, authorization: Annotated[str, Header()] = "") -> dict:  # fmt: skip
    """Delivery address of webhook connectors. The token belongs to one connector and opens nothing else."""
    body = b""
    async for chunk in request.stream():
        body += chunk
        if len(body) > MAX_BODY:
            raise fail(413, "too_large")
    from starlette.concurrency import run_in_threadpool

    return await run_in_threadpool(deliver, connector_id, authorization, body)


def deliver(connector_id: UUID, authorization: str, body: bytes) -> dict:
    token = authorization.removeprefix("Bearer ").strip()
    if not re.fullmatch(r"[A-Za-z0-9_-]{43}", token):
        raise fail(401, "unauthorized")
    row = database(
        lambda c: c.execute("SELECT * FROM connectors WHERE id = %s AND token_hash = %s", (connector_id, digest(token))).fetchone(),
        everyone=True,
    )  # fmt: skip
    room = None if row else database(lambda c: c.execute("SELECT org_id, enabled FROM dc_sources WHERE id = %s AND token_hash = %s", (connector_id, digest(token))).fetchone(), everyone=True)  # fmt: skip
    if not row and not room:
        raise fail(401, "unauthorized")
    narrow((row or room)["org_id"])
    try:
        with connect_redis() as client:
            key = f"sentinel:ingest:{connector_id}:{now():%H%M}"
            count = client.incr(key)
            client.expire(key, 120)
    except RedisError as error:
        raise fail(503, "database_unavailable") from error
    if count > PER_MINUTE:
        raise fail(429, "rate_limited")
    if room:
        from . import datacenter

        try:
            return datacenter.deliver(connector_id, digest(token), body.decode("utf-8")) or {}  # fmt: skip
        except UnicodeDecodeError as error:
            raise fail(422, "unreadable", where="utf-8") from error
    if not row["enabled"]:
        raise fail(409, "disabled")
    plugin = database(lambda c: plugins(c, row["org_id"])).get(row["plugin_id"])
    if not plugin or not plugin["enabled"]:
        raise fail(409, "plugin_not_found")
    try:
        text = body.decode("utf-8")
    except UnicodeDecodeError as error:
        raise fail(422, "unreadable", where="utf-8") from error
    return take(row, plugin["manifest"], text)
