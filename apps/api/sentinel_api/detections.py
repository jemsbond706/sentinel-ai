"""Detection rules and their validation (`/detections`).

A rule counts as proven only when its current version matched its own positive samples and stayed silent on the
negative ones. All tests run in this process on stored samples or on events already received; nothing is sent to any
device or network.
"""

from __future__ import annotations

import hashlib
import json
import re
import time
from typing import Annotated, Literal
from uuid import UUID, uuid4

from fastapi import APIRouter, Depends, Query, Response
from psycopg.types.json import Jsonb
from pydantic import Field, field_validator

from .auth import BoundedBodyRoute, no_cache
from .common import Strict, Text, database, fail, log, one, person
from .inventory import Member
from .sigma import Rule, RuleError

router = APIRouter(
    prefix="/detections",
    tags=["detections"],
    route_class=BoundedBodyRoute,
    dependencies=[Depends(no_cache)],
)
# Sigma field -> column of security_events. A rule that needs another field has no data here.
FIELDS = {
    "src_ip": "host(src_ip)", "dst_ip": "host(dst_ip)", "src_port": "src_port", "dst_port": "dst_port", "action": "action",
    "SourceIp": "host(src_ip)", "DestinationIp": "host(dst_ip)", "DestinationPort": "dst_port", "SourcePort": "src_port",
    "hostname": "device", "Computer": "device", "User": "subject", "user": "subject", "name": "name", "category": "category",
    "severity": "severity", "vendor": "vendor", "message": "message", "country": "src_country",
}  # fmt: skip
# Sigma log source -> whether Nazar stores that kind of record at all.
SOURCES = {"firewall", "ids", "ips", "webserver", "proxy", "authentication", "vpn", "network_connection", "network", "antivirus"}  # fmt: skip
SLOW_MS = 1.0


def source_known(rule: Rule) -> bool:
    return bool(
        SOURCES & {rule.source.get("category", ""), rule.source.get("service", "")}
    )


def fingerprint(rule: Rule) -> str:
    """The same logic written twice is one rule, whatever the titles say."""
    body = {"d": rule.raw["detection"], "s": rule.source}
    return hashlib.sha256(json.dumps(body, sort_keys=True, default=str).encode()).hexdigest()  # fmt: skip


def status(row: dict, rule: Rule | None) -> str:
    if row["state"] in ("disabled", "deprecated"):
        return row["state"]
    if rule is None:
        return "invalid"
    if not source_known(rule) or any(f not in FIELDS for f in rule.fields):
        return "missing_source"
    if row["tested_version"] != row["version"]:
        return "draft" if row["state"] == "draft" else "untested"
    return "passed" if row["test_ok"] else "failed"


def parsed(body: str) -> Rule | None:
    try:
        return Rule(body)
    except RuleError:
        return None


def shaped(row: dict) -> dict:
    rule = parsed(row["body"])
    raw = rule.raw if rule else {}
    return {
        **{k: row[k] for k in ("id", "title", "version", "state", "owner", "tested_at", "test_ok", "test_report", "updated_at")},
        "status": status(row, rule),
        "level": raw.get("level"),
        "author": str(raw.get("author") or "")[:120],
        "category": rule.source if rule else {},
        "fields": rule.fields if rule else [],
        "missing_fields": [f for f in rule.fields if f not in FIELDS] if rule else [],
        "techniques": rule.techniques if rule else [],
        "fingerprint": fingerprint(rule) if rule else None,
    }  # fmt: skip


LIST_SQL = "SELECT r.*, u.username AS owner FROM detection_rules r LEFT JOIN local_accounts u ON u.id = r.owner_id WHERE r.org_id = %s"


def inventory(c, org_id) -> list[dict]:
    rows = [shaped(r) for r in c.execute(LIST_SQL + " ORDER BY r.updated_at DESC LIMIT 1000", (org_id,)).fetchall()]  # fmt: skip
    first: dict = {}
    for r in sorted(rows, key=lambda r: r["updated_at"]):
        if r["fingerprint"]:
            r["duplicate_of"] = first.get(r["fingerprint"])
            first.setdefault(r["fingerprint"], r["title"])
    return rows


@router.get("")
def listing(member: Member) -> dict:
    rows = database(lambda c: inventory(c, member.org_id))
    tested = [r for r in rows if r["status"] in ("passed", "failed")]
    speed = [r["test_report"]["ms_per_event"] for r in tested if r["test_report"]]
    active = [r for r in rows if r["state"] == "active"]
    return {
        "rules": rows,
        "summary": {
            "total": len(rows),
            "active": len(active),
            "tested": len(tested),
            "failed": sum(r["status"] == "failed" for r in rows),
            "missing_source": sum(r["status"] == "missing_source" for r in rows),
            "coverage": round(100 * sum(r["status"] == "passed" for r in active) / len(active)) if active else None,
            "ms_per_event": max(speed, default=None),
            "last_test": max((r["tested_at"] for r in rows if r["tested_at"]), default=None),
        },
        "fields": sorted(FIELDS),
        "can_edit": member.can("automation", "configure"),
        "can_test": member.can("siem", "execute"),
    }  # fmt: skip


Event = Annotated[dict[str, str | int | float | bool | None], Field(max_length=60)]


class Fixtures(Strict):
    positive: Annotated[list[Event], Field(max_length=50)] = []
    negative: Annotated[list[Event], Field(max_length=50)] = []


class RuleInput(Strict):
    body: Text(20000, 1)
    state: Literal["draft", "active", "disabled", "deprecated"] = "draft"
    owner_id: UUID | None = None
    fixtures: Fixtures = Fixtures()

    @field_validator("body")
    @classmethod
    def printable(cls, value):
        if "\x00" in value:
            raise ValueError("body")
        return value


def understood(body: str) -> Rule:
    try:
        return Rule(body)
    except RuleError as error:
        raise fail(422, f"rule_{error.code}", where=error.where) from error


@router.post("/validate")
def validate(payload: RuleInput, member: Member) -> dict:
    """Checks without saving: schema, syntax, fields, data source, samples."""
    rule = understood(payload.body)
    return {**run(rule, payload.fixtures.model_dump()), "fields": rule.fields, "missing_fields": [f for f in rule.fields if f not in FIELDS],
        "source_known": source_known(rule), "techniques": rule.techniques}  # fmt: skip


def run(rule: Rule, fixtures: dict) -> dict:
    results = []
    for kind, wanted in (("positive", True), ("negative", False)):
        for at, event in enumerate(fixtures[kind]):
            got = rule.matches(event)
            results.append({"kind": kind, "index": at, "matched": got, "ok": got == wanted})  # fmt: skip
    # Speed on this computer, over at least 2000 evaluations, so one slow start does not decide.
    events = fixtures["positive"] + fixtures["negative"]
    speed = None
    if events:
        rounds = max(2000 // len(events), 1)
        begin = time.perf_counter()
        for _ in range(rounds):
            for event in events:
                rule.matches(event)
        speed = round((time.perf_counter() - begin) * 1000 / (rounds * len(events)), 4)
    complete = bool(fixtures["positive"]) and bool(fixtures["negative"])
    return {
        "ok": complete and all(r["ok"] for r in results),
        "complete": complete,
        "results": results,
        "ms_per_event": speed,
        "slow": speed is not None and speed > SLOW_MS,
    }


def store(member, rule_id: UUID, payload: RuleInput, create: bool) -> dict:
    rule = understood(payload.body)

    def work(c):
        person(c, member.org_id, payload.owner_id)
        version, action = 1, "created"
        if not create:
            old = one(c, "detection_rules", member.org_id, rule_id, lock=True)
            changed = old["body"] != payload.body or old["fixtures"] != payload.fixtures.model_dump()  # fmt: skip
            version = old["version"] + changed
            action = "changed" if changed else f"state:{payload.state}"
        c.execute(
            """INSERT INTO detection_rules (org_id, id, title, body, version, state, owner_id, fixtures) VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
               ON CONFLICT (org_id, id) DO UPDATE SET title = EXCLUDED.title, body = EXCLUDED.body, version = EXCLUDED.version, state = EXCLUDED.state,
                 owner_id = EXCLUDED.owner_id, fixtures = EXCLUDED.fixtures, updated_at = now()""",
            (member.org_id, rule_id, rule.raw["title"][:200], payload.body, version, payload.state, payload.owner_id, Jsonb(payload.fixtures.model_dump())),
        )  # fmt: skip
        c.execute(
            "INSERT INTO detection_history (org_id, rule_id, version, action, actor_id, body) VALUES (%s, %s, %s, %s, %s, %s)",
            (member.org_id, rule_id, version, action, member.actor_id, payload.body),
        )
        return version

    version = database(work)
    log(member, "automation", "detection.saved", rule.raw["title"], level="security", version=version, state=payload.state)  # fmt: skip
    return {"id": rule_id, "version": version}


@router.post("", status_code=201)
def create(payload: RuleInput, member: Member) -> dict:
    return store(member, uuid4(), payload, True)


@router.put("/{rule_id}")
def update(rule_id: UUID, payload: RuleInput, member: Member) -> dict:
    return store(member, rule_id, payload, False)


@router.delete("/{rule_id}", status_code=204)
def delete(rule_id: UUID, member: Member) -> Response:
    """Only a draft disappears; a rule that has worked is marked deprecated and keeps its history."""

    def work(c):
        row = one(c, "detection_rules", member.org_id, rule_id, lock=True)
        if row["state"] != "draft":
            raise fail(409, "only_drafts")
        c.execute(
            "DELETE FROM detection_rules WHERE org_id = %s AND id = %s",
            (member.org_id, rule_id),
        )
        return row["title"]

    log(member, "automation", "detection.deleted", database(work), level="security")
    return Response(status_code=204)


@router.get("/{rule_id}")
def detail(rule_id: UUID, member: Member) -> dict:
    def work(c):
        row = c.execute(LIST_SQL + " AND r.id = %s", (member.org_id, rule_id)).fetchone()  # fmt: skip
        if not row:
            raise fail(404, "not_found")
        history = c.execute(
            """SELECT h.version, h.action, h.at, u.username AS actor FROM detection_history h LEFT JOIN local_accounts u ON u.id = h.actor_id
               WHERE h.org_id = %s AND h.rule_id = %s ORDER BY h.id DESC LIMIT 50""",
            (member.org_id, rule_id),
        ).fetchall()
        return {**shaped(row), "body": row["body"], "fixtures": row["fixtures"], "owner_id": row["owner_id"], "history": history}  # fmt: skip

    return database(work)


@router.post("/{rule_id}/test")
def test(rule_id: UUID, member: Member) -> dict:
    def work(c):
        row = one(c, "detection_rules", member.org_id, rule_id, lock=True)
        report = run(understood(row["body"]), row["fixtures"])
        c.execute(
            "UPDATE detection_rules SET tested_version = version, tested_at = now(), test_ok = %s, test_report = %s WHERE org_id = %s AND id = %s",
            (report["ok"], Jsonb(report), member.org_id, rule_id),
        )
        return row["title"], report

    title, report = database(work)
    log(member, "automation", "detection.tested", title, ok=report["ok"])
    return report


SCAN = 20000


@router.get("/{rule_id}/hunt")
def hunt(
    rule_id: UUID, member: Member, hours: Annotated[int, Query(ge=1, le=720)] = 24
) -> dict:
    """What the rule would have found in events already received (newest 20 000 of the period)."""

    def work(c):
        rule = understood(one(c, "detection_rules", member.org_id, rule_id)["body"])
        missing = [f for f in rule.fields if f not in FIELDS]
        if missing or not source_known(rule):
            raise fail(409, "missing_source", fields=missing)
        columns = ", ".join(f'{sql} AS "{name}"' for name, sql in FIELDS.items())
        rows = c.execute(
            f"""SELECT id AS "_id", occurred_at AS "_at", {columns} FROM security_events
                WHERE org_id = %s AND occurred_at > now() - make_interval(hours => %s) ORDER BY occurred_at DESC LIMIT %s""",
            (member.org_id, hours, SCAN),
        ).fetchall()
        hits = [r for r in rows if rule.matches({k: v for k, v in r.items() if k[0] != "_"})]  # fmt: skip
        return {
            "scanned": len(rows),
            "limited": len(rows) == SCAN,
            "matched": len(hits),
            "events": [{"id": h["_id"], "at": h["_at"], "name": h["name"], "severity": h["severity"], "src_ip": h["src_ip"], "device": h["hostname"]} for h in hits[:50]],
        }  # fmt: skip

    return database(work)


def convert(body: str) -> str:
    """The rule as a Nazar query for Discover, when it is simple enough to be exact; otherwise an empty text."""
    rule = understood(body)
    names = {"src_ip": "source.ip", "dst_ip": "destination.ip", "dst_port": "destination.port", "severity": "severity"}  # fmt: skip
    detection = {k: v for k, v in rule.raw["detection"].items() if k != "condition"}
    if len(detection) != 1 or rule.raw["detection"]["condition"].strip() not in detection:  # fmt: skip
        return ""
    body_ = next(iter(detection.values()))
    if not isinstance(body_, dict) or any(k not in names for k in body_):
        return ""
    parts = []
    for key, value in body_.items():
        items = value if isinstance(value, list) else [value]
        if any(not re.fullmatch(r"[\w.:/-]+", str(i)) for i in items):
            return ""
        parts.append(f"{names[key]}:{items[0]}" if len(items) == 1 else f"{names[key]}:({' OR '.join(map(str, items))})")  # fmt: skip
    return " AND ".join(parts)


@router.get("/{rule_id}/query")
def as_query(rule_id: UUID, member: Member) -> dict:
    return {
        "query": database(
            lambda c: convert(
                one(c, "detection_rules", member.org_id, rule_id)["body"]
            )
        )
    }
