"""Real collectors: an agent inside the customer network checks reachability (ICMP echo) of assigned assets.

Security model (docs/COLLECTOR_AGENT.md):
- The agent connects out to Nazar over HTTPS; Nazar never connects to it, so no inbound port is opened.
- An administrator creates a collector and gets a one-time enrollment token, valid for 24 hours. The agent
  exchanges it for its own long secret. Only SHA-256 hashes of both are stored; revoking clears them.
- An administrator assigns assets. Each asset's address must be inside an approved, currently valid Scope
  Manager authorization when it is assigned, when the agent fetches its tasks and when results come back.
  Scope rules accept private, shared and documentation address space only.
- Results are accepted only for assets currently assigned to the reporting collector, within a time window;
  a resent batch is deduplicated by (asset, observed_at).
"""

import hashlib
import re
import secrets
from datetime import UTC, datetime, timedelta
from typing import Annotated, Literal
from uuid import UUID, uuid4

import psycopg
from fastapi import APIRouter, Depends, Header, HTTPException
from psycopg.rows import dict_row
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator

from . import scope_policy, vendors
from .activity import write_event
from .auth import BoundedBodyRoute, no_cache
from .inventory import Admin, Member
from .monitoring_worker import observe
from .scope import load as load_scope
from .scope import policy_view
from .storage import connect_everyone, connect_postgres, narrow

ENROLLMENT_PREFIX = "nze_"
SECRET_PREFIX = "nzc_"
ENROLLMENT_TTL = timedelta(hours=24)
MAX_COLLECTORS = 20
MAX_TARGETS = 50
MAX_RESULTS = 200
RESULT_MAX_AGE = timedelta(hours=1)
RESULT_MAX_SKEW = timedelta(minutes=2)
PING_TIMEOUT_MS = 1000

router = APIRouter(
    prefix="/collectors",
    tags=["collectors"],
    route_class=BoundedBodyRoute,
    dependencies=[Depends(no_cache)],
)
AGENT_BODY_BYTES = 256 * 1024


class AgentBodyRoute(BoundedBodyRoute):
    """A results batch (up to MAX_RESULTS samples, some with SNMP values) is larger than a form.

    Only /results gets the large limit: /enroll is unauthenticated and carries a token and a host name."""

    def __init__(self, path: str, *args, **kwargs):
        super().__init__(path, *args, **kwargs)
        if self.path.endswith("/results"):
            self.limit = AGENT_BODY_BYTES


agent_router = APIRouter(
    prefix="/collector-agent",
    tags=["collector agent"],
    route_class=AgentBodyRoute,
    dependencies=[Depends(no_cache)],
)


def digest(value: str) -> str:
    return hashlib.sha256(value.encode()).hexdigest()


def new_token(prefix: str) -> str:
    return prefix + secrets.token_urlsafe(32)


def unavailable(error: Exception) -> HTTPException:
    return HTTPException(503, "Collector service unavailable")


def refused(code: str, status: int = 422, **extra) -> HTTPException:
    return HTTPException(status, {"code": code, **extra})


def scope_rules(connection, org_id) -> list[scope_policy.Authorization]:
    return [policy_view(entry) for entry in load_scope(connection, org_id)]


def allowed(address: str, rules, now: datetime) -> scope_policy.Decision:
    return scope_policy.decide(address, rules, now)


def record(connection, org_id, collector_id, action, actor_id=None, detail=""):
    connection.execute(
        """INSERT INTO collector_agent_events (org_id, collector_id, actor_id, action, detail)
           VALUES (%s, %s, %s, %s, %s)""",
        (org_id, collector_id, actor_id, action, detail[:300]),
    )


def online(row: dict, now: datetime) -> bool:
    seen = row.get("last_seen_at")
    return bool(
        row["state"] == "active"
        and seen
        and now - seen <= timedelta(seconds=3 * row["interval_seconds"] + 30)
    )


# ---------------------------------------------------------------- administrators


class CollectorInput(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    name: str = Field(min_length=2, max_length=60)
    interval_seconds: int = Field(default=60, ge=30, le=3600)

    @field_validator("name")
    @classmethod
    def clean(cls, name: str) -> str:
        name = " ".join(name.split())
        if len(name) < 2 or any(ord(c) < 32 for c in name):
            raise ValueError("Use 2–60 printable characters.")
        return name


class TargetsInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    asset_ids: list[UUID] = Field(max_length=MAX_TARGETS)

    @field_validator("asset_ids")
    @classmethod
    def unique(cls, ids: list[UUID]) -> list[UUID]:
        if len(set(ids)) != len(ids):
            raise ValueError("Each asset can be listed only once.")
        return ids


def collector_rows(cursor, org_id, collector_id=None) -> list[dict]:
    rows = cursor.execute(
        """SELECT c.id, c.name, c.state, c.interval_seconds, c.created_at, c.enrolled_at,
                  c.enrollment_expires_at, c.last_seen_at, c.agent_version, c.agent_host, c.revoked_at,
                  creator.username AS created_by
           FROM collector_agents c LEFT JOIN local_accounts creator ON creator.id = c.created_by
           WHERE c.org_id = %s AND (%s::uuid IS NULL OR c.id = %s)
           ORDER BY (c.state = 'revoked'), c.created_at DESC""",
        (org_id, collector_id, collector_id),
    ).fetchall()
    targets = cursor.execute(
        """SELECT t.collector_id, a.id AS asset_id, a.name, host(a.address) AS address,
                  s.reachable, s.latency_ms, s.observed_at,
                  f.ok AS snmp_ok, f.version AS snmp_version, f.error AS snmp_error, f.sys_name, f.vendor,
                  f.uptime_seconds, f.observed_at AS snmp_observed_at
           FROM collector_agent_targets t
           JOIN assets a ON a.org_id = t.org_id AND a.id = t.asset_id
           LEFT JOIN asset_snmp_facts f
             ON f.org_id = a.org_id AND f.asset_id = a.id AND f.collector_id = t.collector_id
           LEFT JOIN LATERAL (
               SELECT reachable, latency_ms, observed_at FROM monitoring_samples
               WHERE org_id = a.org_id AND asset_id = a.id AND collector_id = t.collector_id
               ORDER BY observed_at DESC LIMIT 1
           ) s ON true
           WHERE t.org_id = %s ORDER BY a.address""",
        (org_id,),
    ).fetchall()
    by_collector: dict = {}
    for target in targets:
        target["vendor_label"] = (
            vendors.LABELS.get(target["vendor"]) if target["vendor"] else None
        )
        by_collector.setdefault(target.pop("collector_id"), []).append(target)
    now = datetime.now(UTC)
    for row in rows:
        row["online"] = online(row, now)
        row["enrollment_open"] = (
            row["state"] == "pending" and row["enrollment_expires_at"] > now
        )
        row["targets"] = by_collector.get(row["id"], [])
    return rows


@router.get("")
def list_collectors(member: Member):
    try:
        with (
            connect_postgres() as connection,
            connection.cursor(row_factory=dict_row) as cursor,
        ):
            rows = collector_rows(cursor, member.org_id)
            rules = scope_rules(connection, member.org_id)
            assets = cursor.execute(
                """SELECT a.id, a.name, host(a.address) AS address, t.collector_id
                   FROM assets a LEFT JOIN collector_agent_targets t
                     ON t.org_id = a.org_id AND t.asset_id = a.id
                   WHERE a.org_id = %s AND NOT a.simulated ORDER BY a.address LIMIT 500""",
                (member.org_id,),
            ).fetchall()
    except psycopg.Error as error:
        raise unavailable(error) from error
    now = datetime.now(UTC)
    for asset in assets:
        decision = allowed(asset["address"], rules, now)
        asset["in_scope"], asset["scope_reason"] = decision.allowed, decision.reason
    return {"role": member.role, "collectors": rows, "assets": assets}


@router.post("", status_code=201)
def create_collector(payload: CollectorInput, member: Admin):
    token = new_token(ENROLLMENT_PREFIX)
    collector_id = uuid4()
    expires = datetime.now(UTC) + ENROLLMENT_TTL
    try:
        with connect_postgres() as connection:
            connection.execute(
                "SELECT pg_advisory_xact_lock(48120422, hashtext(%s::text))",
                (str(member.org_id),),
            )
            count = connection.execute(
                "SELECT count(*) FROM collector_agents WHERE org_id = %s AND state <> 'revoked'",
                (member.org_id,),
            ).fetchone()[0]
            if count >= MAX_COLLECTORS:
                raise refused("too_many_collectors", 409)
            try:
                connection.execute(
                    """INSERT INTO collector_agents (org_id, id, name, enrollment_hash,
                           enrollment_expires_at, interval_seconds, created_by)
                       VALUES (%s, %s, %s, %s, %s, %s, %s)""",
                    (
                        member.org_id,
                        collector_id,
                        payload.name,
                        digest(token),
                        expires,
                        payload.interval_seconds,
                        member.actor_id,
                    ),
                )
            except psycopg.errors.UniqueViolation as error:
                raise refused("name_taken", 409) from error
            record(connection, member.org_id, collector_id, "created", member.actor_id)
    except psycopg.Error as error:
        raise unavailable(error) from error
    write_event(
        member.org_id,
        "collector",
        "collector.created",
        f"Collector '{payload.name}' created; enrollment token valid for 24 h",
        actor=member.username,
        details={"collector_id": collector_id},
    )
    # The token is shown once. Only its hash is stored.
    return {
        "id": collector_id,
        "name": payload.name,
        "enrollment_token": token,
        "enrollment_expires_at": expires,
    }


def locked(connection, member, collector_id) -> tuple:
    row = connection.execute(
        """SELECT name, state FROM collector_agents
           WHERE org_id = %s AND id = %s FOR UPDATE""",
        (member.org_id, collector_id),
    ).fetchone()
    if not row:
        raise HTTPException(404, "Collector not found")
    return row


@router.post("/{collector_id}/token")
def reissue_token(collector_id: UUID, member: Admin):
    """A fresh enrollment token for a collector that has not enrolled yet (the old one stops working)."""
    token = new_token(ENROLLMENT_PREFIX)
    expires = datetime.now(UTC) + ENROLLMENT_TTL
    try:
        with connect_postgres() as connection:
            name, state = locked(connection, member, collector_id)
            if state != "pending":
                raise refused("not_pending", 409)
            connection.execute(
                """UPDATE collector_agents SET enrollment_hash = %s, enrollment_expires_at = %s
                   WHERE org_id = %s AND id = %s""",
                (digest(token), expires, member.org_id, collector_id),
            )
            record(
                connection,
                member.org_id,
                collector_id,
                "token",
                member.actor_id,
            )
    except psycopg.Error as error:
        raise unavailable(error) from error
    write_event(
        member.org_id,
        "collector",
        "collector.token",
        f"New enrollment token for collector '{name}'",
        actor=member.username,
        details={"collector_id": collector_id},
    )
    return {
        "id": collector_id,
        "enrollment_token": token,
        "enrollment_expires_at": expires,
    }


@router.put("/{collector_id}/targets")
def set_targets(collector_id: UUID, payload: TargetsInput, member: Admin):
    try:
        with connect_postgres() as connection:
            name, state = locked(connection, member, collector_id)
            if state == "revoked":
                raise refused("revoked", 409)
            assets = connection.execute(
                """SELECT id, host(address), simulated FROM assets
                   WHERE org_id = %s AND id = ANY(%s::uuid[]) FOR SHARE""",
                (member.org_id, payload.asset_ids),
            ).fetchall()
            if len(assets) != len(payload.asset_ids):
                raise refused("unknown_asset")
            rules = scope_rules(connection, member.org_id)
            now = datetime.now(UTC)
            for asset_id, address, simulated in assets:
                if simulated:
                    raise refused("simulated_asset", address=address)
                decision = allowed(address, rules, now)
                if not decision.allowed:
                    raise refused(
                        "out_of_scope", address=address, reason=decision.reason
                    )
            taken = connection.execute(
                """SELECT host(a.address) FROM collector_agent_targets t
                   JOIN assets a ON a.org_id = t.org_id AND a.id = t.asset_id
                   WHERE t.org_id = %s AND t.asset_id = ANY(%s::uuid[]) AND t.collector_id <> %s
                   LIMIT 1""",
                (member.org_id, payload.asset_ids, collector_id),
            ).fetchone()
            if taken:
                raise refused("asset_taken", 409, address=taken[0])
            connection.execute(
                "DELETE FROM collector_agent_targets WHERE org_id = %s AND collector_id = %s",
                (member.org_id, collector_id),
            )
            for asset_id in payload.asset_ids:
                connection.execute(
                    """INSERT INTO collector_agent_targets (org_id, collector_id, asset_id)
                       VALUES (%s, %s, %s)""",
                    (member.org_id, collector_id, asset_id),
                )
            record(
                connection,
                member.org_id,
                collector_id,
                "targets",
                member.actor_id,
                ", ".join(address for _, address, _ in assets),
            )
    except psycopg.Error as error:
        raise unavailable(error) from error
    write_event(
        member.org_id,
        "collector",
        "collector.targets",
        f"Collector '{name}' now checks {len(payload.asset_ids)} assets",
        actor=member.username,
        details={"collector_id": collector_id, "targets": len(payload.asset_ids)},
    )
    return {"id": collector_id, "asset_ids": payload.asset_ids}


@router.post("/{collector_id}/revoke")
def revoke(collector_id: UUID, member: Admin):
    try:
        with connect_postgres() as connection:
            name, state = locked(connection, member, collector_id)
            if state != "revoked":
                connection.execute(
                    """UPDATE collector_agents SET state = 'revoked', enrollment_hash = NULL,
                           secret_hash = NULL, revoked_at = clock_timestamp(), revoked_by = %s
                       WHERE org_id = %s AND id = %s""",
                    (member.actor_id, member.org_id, collector_id),
                )
                connection.execute(
                    "DELETE FROM collector_agent_targets WHERE org_id = %s AND collector_id = %s",
                    (member.org_id, collector_id),
                )
                record(
                    connection, member.org_id, collector_id, "revoked", member.actor_id
                )
    except psycopg.Error as error:
        raise unavailable(error) from error
    if state != "revoked":
        write_event(
            member.org_id,
            "collector",
            "collector.revoked",
            f"Collector '{name}' revoked; its secret no longer works",
            level="warning",
            actor=member.username,
            details={"collector_id": collector_id},
        )
    return {"id": collector_id, "state": "revoked"}


@router.get("/events")
def events(member: Admin):
    with (
        connect_postgres() as connection,
        connection.cursor(row_factory=dict_row) as cursor,
    ):
        return cursor.execute(
            """SELECT e.id, e.collector_id, c.name, e.action, e.detail, e.occurred_at,
                      actor.username AS actor
               FROM collector_agent_events e
               LEFT JOIN collector_agents c ON c.org_id = e.org_id AND c.id = e.collector_id
               LEFT JOIN local_accounts actor ON actor.id = e.actor_id
               WHERE e.org_id = %s ORDER BY e.id DESC LIMIT 100""",
            (member.org_id,),
        ).fetchall()


# ---------------------------------------------------------------- the agent


class EnrollInput(BaseModel):
    model_config = ConfigDict(extra="forbid", strict=True)
    token: str = Field(min_length=20, max_length=100)
    host: str = Field(default="", max_length=120)
    version: str = Field(default="", max_length=40)


class Agent(BaseModel):
    org_id: UUID
    id: UUID
    name: str
    interval_seconds: int


def agent_secret(authorization: str) -> str:
    scheme, _, value = authorization.partition(" ")
    value = value.strip()
    if scheme.lower() != "bearer" or not value.startswith(SECRET_PREFIX):
        raise HTTPException(401, "Collector secret required")
    if len(value) > 100:
        raise HTTPException(401, "Collector secret required")
    return value


def current_agent(
    authorization: Annotated[str, Header(max_length=200)] = "",
) -> Agent:
    secret = agent_secret(authorization)
    try:
        with connect_everyone() as connection:
            row = connection.execute(
                """UPDATE collector_agents SET last_seen_at = clock_timestamp()
                   WHERE secret_hash = %s AND state = 'active'
                   RETURNING org_id, id, name, interval_seconds""",
                (digest(secret),),
            ).fetchone()
    except psycopg.Error as error:
        raise unavailable(error) from error
    if not row:
        raise HTTPException(401, "Collector secret required")
    narrow(row[0])
    return Agent(org_id=row[0], id=row[1], name=row[2], interval_seconds=row[3])


CurrentAgent = Annotated[Agent, Depends(current_agent)]


@agent_router.post("/enroll")
def enroll(payload: EnrollInput):
    if not payload.token.startswith(ENROLLMENT_PREFIX):
        raise HTTPException(401, "Enrollment token is not valid")
    secret = new_token(SECRET_PREFIX)
    try:
        with connect_everyone() as connection:
            row = connection.execute(
                """UPDATE collector_agents
                   SET state = 'active', enrollment_hash = NULL, secret_hash = %s,
                       enrolled_at = clock_timestamp(), last_seen_at = clock_timestamp(),
                       agent_host = NULLIF(%s, ''), agent_version = NULLIF(%s, '')
                   WHERE enrollment_hash = %s AND state = 'pending'
                     AND enrollment_expires_at > clock_timestamp()
                   RETURNING org_id, id, name, interval_seconds""",
                (digest(secret), payload.host, payload.version, digest(payload.token)),
            ).fetchone()
            if row:
                record(
                    connection, row[0], row[1], "enrolled", detail=payload.host[:120]
                )
    except psycopg.Error as error:
        raise unavailable(error) from error
    # Unknown, used, expired and revoked tokens all get the same answer.
    if not row:
        raise HTTPException(401, "Enrollment token is not valid")
    org_id, collector_id, name, interval = row
    write_event(
        org_id,
        "collector",
        "collector.enrolled",
        f"Collector '{name}' enrolled"
        + (f" from {payload.host[:60]}" if payload.host else ""),
        details={"collector_id": collector_id},
    )
    return {
        "collector_id": collector_id,
        "name": name,
        "secret": secret,
        "interval_seconds": interval,
    }


def assigned(connection, agent: Agent) -> list[tuple]:
    """(asset_id, name, address) assigned to this agent and inside scope right now."""
    rows = connection.execute(
        """SELECT a.id, a.name, host(a.address) FROM collector_agent_targets t
           JOIN assets a ON a.org_id = t.org_id AND a.id = t.asset_id
           WHERE t.org_id = %s AND t.collector_id = %s AND NOT a.simulated
           ORDER BY a.address""",
        (agent.org_id, agent.id),
    ).fetchall()
    rules = scope_rules(connection, agent.org_id)
    now = datetime.now(UTC)
    return [row for row in rows if allowed(row[2], rules, now).allowed]


@agent_router.get("/tasks")
def tasks(agent: CurrentAgent):
    try:
        with connect_postgres() as connection:
            targets = assigned(connection, agent)
    except psycopg.Error as error:
        raise unavailable(error) from error
    return {
        "collector_id": agent.id,
        "interval_seconds": agent.interval_seconds,
        "timeout_ms": PING_TIMEOUT_MS,
        "targets": [
            {"asset_id": asset_id, "address": address}
            for asset_id, _, address in targets
        ],
    }


OBJECT_ID = re.compile(r"\.?[0-9][0-9.]{0,127}")


class SnmpResult(BaseModel):
    """System values one agent read over SNMP. Never credentials: the agent keeps those."""

    model_config = ConfigDict(extra="forbid")
    ok: bool
    version: Literal["v2c", "v3"]
    error: Literal["timeout", "auth", "error", "unavailable"] | None = None
    sys_name: str | None = Field(default=None, max_length=255)
    sys_descr: str | None = Field(default=None, max_length=500)
    sys_object_id: str | None = None
    uptime_seconds: int | None = Field(default=None, ge=0, le=10**10)

    @field_validator("sys_object_id", mode="before")
    @classmethod
    def object_id_or_none(cls, value):
        """A device that answers sysObjectID with something that is not an OID loses only that value.

        Rejecting it would fail the whole batch, and the agent would resend the same batch every cycle."""
        if isinstance(value, str) and OBJECT_ID.fullmatch(value):
            return value
        return None

    @model_validator(mode="after")
    def consistent(self):
        if self.ok == (self.error is not None):
            raise ValueError("ok and error disagree")
        return self


def clean_text(value: str | None) -> str | None:
    """Printable text only: a device's sysDescr is shown to people."""
    if value is None:
        return None
    text = "".join(c if c.isprintable() else " " for c in value)
    return " ".join(text.split()) or None


def save_snmp(
    connection, org_id, asset_id, collector_id, observed_at, snmp: SnmpResult
) -> None:
    descr, name = clean_text(snmp.sys_descr), clean_text(snmp.sys_name)
    object_id = snmp.sys_object_id.lstrip(".") if snmp.sys_object_id else None
    vendor = vendors.identify(object_id, descr) if snmp.ok else None
    connection.execute(
        """INSERT INTO asset_snmp_facts AS f (org_id, asset_id, collector_id, observed_at, ok, version, error,
               sys_name, sys_descr, sys_object_id, uptime_seconds, vendor, last_ok_at)
           VALUES (%(org)s, %(asset)s, %(collector)s, %(at)s, %(ok)s, %(version)s, %(error)s,
               %(name)s, %(descr)s, %(oid)s, %(uptime)s, %(vendor)s, CASE WHEN %(ok)s THEN %(at)s END)
           ON CONFLICT (org_id, asset_id) DO UPDATE SET
               collector_id = excluded.collector_id, observed_at = excluded.observed_at, ok = excluded.ok,
               version = excluded.version, error = excluded.error,
               sys_name = CASE WHEN excluded.ok THEN excluded.sys_name ELSE f.sys_name END,
               sys_descr = CASE WHEN excluded.ok THEN excluded.sys_descr ELSE f.sys_descr END,
               sys_object_id = CASE WHEN excluded.ok THEN excluded.sys_object_id ELSE f.sys_object_id END,
               uptime_seconds = CASE WHEN excluded.ok THEN excluded.uptime_seconds ELSE f.uptime_seconds END,
               vendor = CASE WHEN excluded.ok THEN excluded.vendor ELSE f.vendor END,
               last_ok_at = CASE WHEN excluded.ok THEN excluded.observed_at ELSE f.last_ok_at END
           WHERE f.observed_at < excluded.observed_at""",
        {
            "org": org_id,
            "asset": asset_id,
            "collector": collector_id,
            "at": observed_at,
            "ok": snmp.ok,
            "version": snmp.version,
            "error": snmp.error,
            "name": name,
            "descr": descr,
            "oid": object_id,
            "uptime": snmp.uptime_seconds,
            "vendor": vendor,
        },
    )


class Result(BaseModel):
    model_config = ConfigDict(extra="forbid")
    asset_id: UUID
    reachable: bool
    latency_ms: int | None = Field(default=None, ge=0, le=60000)
    observed_at: datetime
    error: str | None = Field(default=None, pattern="^(unreachable|timeout)$")
    snmp: SnmpResult | None = None

    @field_validator("observed_at")
    @classmethod
    def aware(cls, value: datetime) -> datetime:
        if value.tzinfo is None:
            raise ValueError("observed_at needs a time zone")
        return value


class ResultsInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    results: list[Result] = Field(max_length=MAX_RESULTS)


@agent_router.post("/results")
def results(payload: ResultsInput, agent: CurrentAgent):
    accepted = duplicates = rejected = 0
    events = []
    now = datetime.now(UTC)
    try:
        with connect_postgres() as connection:
            targets = {row[0]: row for row in assigned(connection, agent)}
            for result in payload.results:
                target = targets.get(result.asset_id)
                too_old = result.observed_at < now - RESULT_MAX_AGE
                if not target or too_old or result.observed_at > now + RESULT_MAX_SKEW:
                    rejected += 1
                    continue
                asset_id, name, address = target
                reachable = result.reachable
                inserted = connection.execute(
                    """INSERT INTO monitoring_samples (org_id, asset_id, observed_at, reachable,
                           latency_ms, scheduled, collector_protocol, collector_error, collector_id)
                       VALUES (%s, %s, %s, %s, %s, false, 'icmp', %s, %s)
                       ON CONFLICT DO NOTHING RETURNING observed_at""",
                    (
                        agent.org_id,
                        asset_id,
                        result.observed_at,
                        reachable,
                        result.latency_ms if reachable else None,
                        None if reachable else (result.error or "unreachable"),
                        agent.id,
                    ),
                ).fetchone()
                if not inserted:
                    duplicates += 1
                    continue
                accepted += 1
                if result.snmp is not None:
                    save_snmp(
                        connection,
                        agent.org_id,
                        asset_id,
                        agent.id,
                        result.observed_at,
                        result.snmp,
                    )
                event = observe(
                    connection,
                    agent.org_id,
                    asset_id,
                    name,
                    address,
                    reachable,
                    result.observed_at,
                )
                if event:
                    events.append(event)
            if rejected:
                record(
                    connection,
                    agent.org_id,
                    agent.id,
                    "refused",
                    detail=str(rejected),  # the UI words it in the reader's language
                )
    except psycopg.Error as error:
        raise unavailable(error) from error
    for action, level, message, asset_id in events:
        write_event(
            agent.org_id,
            "monitoring",
            action,
            message,
            level=level,
            details={"asset_id": asset_id, "collector_id": agent.id},
        )
    return {"accepted": accepted, "duplicates": duplicates, "rejected": rejected}
