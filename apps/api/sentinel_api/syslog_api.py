"""Syslog sources (which networks may send) and read-only search over received messages."""

from datetime import UTC, datetime
from typing import Literal
from uuid import UUID, uuid4

import psycopg
from fastapi import APIRouter, Depends, HTTPException, Query
from psycopg.rows import dict_row
from pydantic import BaseModel, ConfigDict, Field

from .activity import write_event
from .auth import BoundedBodyRoute, no_cache
from .inventory import Admin, Member
from .storage import connect_postgres
from .syslog_parse import FACILITIES, SEVERITIES, validate_network

router = APIRouter(
    prefix="/syslog",
    tags=["syslog"],
    route_class=BoundedBodyRoute,
    dependencies=[Depends(no_cache)],
)
MAX_SOURCES = 100
RECEIVER_STALE_SECONDS = 60
SUMMARY_CAP = 100_000


class SourceInput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    name: str = Field(min_length=2, max_length=80)
    network: str = Field(min_length=2, max_length=50)
    asset_id: UUID | None = None
    transport: Literal["any", "tcp", "tls"] = "any"


class SourceUpdate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: bool | None = None
    transport: Literal["any", "tcp", "tls"] | None = None


def problem(status: int, code: str, value: str = "") -> HTTPException:
    return HTTPException(status, {"code": code, "value": value[:100]})


SOURCE_FIELDS = """s.id, s.name, s.network::text AS network, s.asset_id, s.enabled, s.transport, s.received, s.dropped, s.refused, s.trimmed_at,
    s.last_seen, host(s.last_sender) AS last_sender, s.created_at, a.name AS asset_name,
    creator.username AS created_by"""
SOURCE_JOINS = """LEFT JOIN assets a ON a.org_id = s.org_id AND a.id = s.asset_id
    LEFT JOIN local_accounts creator ON creator.id = s.created_by"""


def receiver_status(cursor) -> dict:
    row = cursor.execute(
        """SELECT heartbeat_at, port, retention_days, rate_per_source, burst_per_source, max_per_org,
                  extract(epoch FROM clock_timestamp() - heartbeat_at)::int AS age
           FROM syslog_receiver_status WHERE id = 1"""
    ).fetchone()
    if not row:
        return {"online": False, "heartbeat_at": None}
    age = row.pop("age")
    return {**row, "online": age <= RECEIVER_STALE_SECONDS}


@router.get("/sources")
def list_sources(member: Member):
    with (
        connect_postgres() as connection,
        connection.cursor(row_factory=dict_row) as cursor,
    ):
        sources = cursor.execute(
            f"SELECT {SOURCE_FIELDS} FROM syslog_sources s {SOURCE_JOINS} WHERE s.org_id = %s ORDER BY s.name",
            (member.org_id,),
        ).fetchall()
        receiver = receiver_status(cursor)
    return {"sources": sources, "receiver": receiver, "role": member.role}


@router.post("/sources", status_code=201)
def create_source(payload: SourceInput, member: Admin):
    try:
        network = validate_network(payload.network)
    except ValueError as error:
        code = str(error) if str(error).startswith("network_") else "invalid_network"
        raise problem(422, code, payload.network) from None
    source_id = uuid4()
    try:
        with connect_postgres() as connection:
            if (
                payload.asset_id
                and not connection.execute(
                    "SELECT 1 FROM assets WHERE org_id = %s AND id = %s",
                    (member.org_id, payload.asset_id),
                ).fetchone()
            ):
                raise problem(404, "asset_not_found")
            count = connection.execute(
                "SELECT count(*) FROM syslog_sources WHERE org_id = %s",
                (member.org_id,),
            ).fetchone()[0]
            if count >= MAX_SOURCES:
                raise problem(409, "too_many_sources", str(MAX_SOURCES))
            connection.execute(
                """INSERT INTO syslog_sources (org_id, id, name, network, asset_id, created_by, transport)
                   VALUES (%s, %s, %s, %s, %s, %s, %s)""",
                (
                    member.org_id,
                    source_id,
                    payload.name,
                    str(network),
                    payload.asset_id,
                    member.actor_id,
                    payload.transport,
                ),
            )
    except psycopg.errors.UniqueViolation:
        raise problem(409, "duplicate_name", payload.name) from None
    except psycopg.errors.ExclusionViolation:
        # Deliberately does not say which source overlaps: it may belong to another organization.
        raise problem(409, "network_overlaps", str(network)) from None
    write_event(
        member.org_id,
        "syslog",
        "source.created",
        f"Syslog source {payload.name} ({network}) registered",
        level="security",
        actor=member.username,
        details={"source": payload.name, "network": str(network)},
    )
    return {"id": source_id, "name": payload.name, "network": str(network)}


@router.patch("/sources/{source_id}")
def update_source(source_id: UUID, payload: SourceUpdate, member: Admin):
    with connect_postgres() as connection:
        row = connection.execute(
            """UPDATE syslog_sources SET enabled = coalesce(%s, enabled), transport = coalesce(%s, transport)
               WHERE org_id = %s AND id = %s RETURNING name, network::text, enabled, transport""",
            (payload.enabled, payload.transport, member.org_id, source_id),
        ).fetchone()
    if not row:
        raise HTTPException(404, "Source not found")
    write_event(
        member.org_id,
        "syslog",
        "source.transport"
        if payload.enabled is None
        else "source.enabled"
        if payload.enabled
        else "source.disabled",
        f"Syslog source {row[0]} ({row[1]}): {'enabled' if row[2] else 'disabled'}, accepts {row[3]}",
        level="security",
        actor=member.username,
        details={"source": row[0]},
    )
    return {"id": source_id, "enabled": row[2], "transport": row[3]}


@router.delete("/sources/{source_id}", status_code=204)
def delete_source(source_id: UUID, member: Admin):
    """Removes the source; messages already received stay until retention removes them."""
    with connect_postgres() as connection:
        row = connection.execute(
            "DELETE FROM syslog_sources WHERE org_id = %s AND id = %s RETURNING name, network::text",
            (member.org_id, source_id),
        ).fetchone()
    if not row:
        raise HTTPException(404, "Source not found")
    write_event(
        member.org_id,
        "syslog",
        "source.deleted",
        f"Syslog source {row[0]} ({row[1]}) removed",
        level="security",
        actor=member.username,
        details={"source": row[0]},
    )


def like_pattern(text: str) -> str:
    escaped = text.replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_")
    return f"%{escaped}%"


@router.get("/messages")
def list_messages(
    member: Member,
    severity: int | None = Query(default=None, ge=0, le=7),
    source_id: UUID | None = None,
    q: str | None = Query(default=None, min_length=1, max_length=100),
    before: int | None = Query(default=None, ge=1),
    limit: int = Query(default=200, ge=1, le=500),
):
    """Newest first. `severity` is a ceiling: 3 shows emergency, alert, critical and error.
    `before` is the id of the oldest message on the previous page."""
    pattern = like_pattern(q.strip()) if q and q.strip() else None
    with (
        connect_postgres() as connection,
        connection.cursor(row_factory=dict_row) as cursor,
    ):
        messages = cursor.execute(
            """SELECT m.id, m.received_at, host(m.sender) AS sender, m.transport, m.format, m.facility,
                      m.severity, m.event_time, m.hostname, m.app, m.procid, m.msgid, m.message,
                      m.source_id, s.name AS source_name, a.name AS asset_name
               FROM syslog_messages m
               LEFT JOIN syslog_sources s ON s.org_id = m.org_id AND s.id = m.source_id
               LEFT JOIN assets a ON a.org_id = s.org_id AND a.id = s.asset_id
               WHERE m.org_id = %s
                 AND (%s::smallint IS NULL OR m.severity <= %s)
                 AND (%s::uuid IS NULL OR m.source_id = %s::uuid)
                 AND (%s::bigint IS NULL OR m.id < %s)
                 AND (%s::text IS NULL OR m.message ILIKE %s OR m.hostname ILIKE %s OR m.app ILIKE %s)
               ORDER BY m.id DESC LIMIT %s""",
            (
                member.org_id,
                severity,
                severity,
                source_id,
                source_id,
                before,
                before,
                pattern,
                pattern,
                pattern,
                pattern,
                limit,
            ),
        ).fetchall()
        # Counting is capped so a busy organization cannot push this request past the statement timeout.
        summary = cursor.execute(
            """SELECT severity, count(*) AS count FROM (
                   SELECT severity FROM syslog_messages
                   WHERE org_id = %s AND received_at >= now() - interval '24 hours' LIMIT %s
               ) recent GROUP BY severity""",
            (member.org_id, SUMMARY_CAP),
        ).fetchall()
    counts = [0] * 8
    for row in summary:
        counts[row["severity"]] = row["count"]
    return {
        "messages": messages,
        "last_24h": counts,
        "last_24h_capped": sum(counts) >= SUMMARY_CAP,
        "next_before": messages[-1]["id"]
        if len(messages) == limit and messages
        else None,
        "generated_at": datetime.now(UTC),
        "facilities": FACILITIES,
        "severities": SEVERITIES,
        "role": member.role,
    }
