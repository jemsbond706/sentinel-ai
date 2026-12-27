"""Data Source Manager (`/datasources`): connections to outside databases and monitoring systems.

A source is `untested` until a real connection has been made, its status always comes from the last real
check, and its password never leaves the server: answers only say whether one is stored.
"""

from __future__ import annotations

import time
from typing import Annotated, Literal
from uuid import UUID, uuid4

import psycopg
from fastapi import APIRouter, Depends, HTTPException
from psycopg.errors import UniqueViolation
from psycopg.rows import dict_row
from pydantic import BaseModel, ConfigDict, Field, SecretStr, field_validator

from . import approvals, vault
from .activity import write_event
from .auth import BoundedBodyRoute, no_cache
from .drivers import DRIVERS, SourceError, Target, allowed_address
from .inventory import Member, Membership
from .storage import connect_postgres


class SourceRoute(BoundedBodyRoute):
    limit = 32 * 1024  # room for a CA certificate


router = APIRouter(
    prefix="/datasources",
    tags=["datasources"],
    route_class=SourceRoute,
    dependencies=[Depends(no_cache)],
)
MAX_SOURCES = 100
SLOW_MS = 1500


class SourceInput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)

    name: Annotated[str, Field(min_length=1, max_length=80)]
    kind: str
    host: Annotated[str, Field(pattern=r"^[A-Za-z0-9._:-]{1,253}$")]
    port: Annotated[int, Field(ge=1, le=65535)]
    database: Annotated[str, Field(max_length=120)] = ""
    username: Annotated[str, Field(max_length=120)] = ""
    # Left out when editing: the stored one is kept.
    secret: Annotated[SecretStr, Field(max_length=4000)] | None = None
    tls: Literal["verify", "off"] = "verify"
    ca_cert: Annotated[str, Field(max_length=20000)] = ""
    connect_timeout: Annotated[int, Field(ge=1, le=15)] = 5
    query_timeout: Annotated[int, Field(ge=1, le=30)] = 5
    tags: Annotated[
        list[Annotated[str, Field(min_length=1, max_length=30)]], Field(max_length=12)
    ] = []

    @field_validator("kind")
    @classmethod
    def known(cls, value: str) -> str:
        if value not in DRIVERS:
            raise ValueError("kind")
        return value


def fail(status: int, code: str) -> HTTPException:
    return HTTPException(status, {"code": code}, headers={"Cache-Control": "no-store"})


def database(work):
    try:
        with (
            connect_postgres() as connection,
            connection.cursor(row_factory=dict_row) as cursor,
        ):
            return work(cursor)
    except UniqueViolation as error:
        raise fail(409, "duplicate_name") from error
    except psycopg.Error as error:
        raise fail(503, "database_unavailable") from error


PUBLIC = """id, name, kind, host, port, database, username, secret IS NOT NULL AS has_secret, tls, ca_cert <> '' AS has_ca,
    connect_timeout, query_timeout, tags, enabled, status, checked_at, last_ok_at, latency_ms, server_version,
    last_error, errors, created_at"""


def bound(org_id, source_id) -> str:
    return f"{org_id}:{source_id}"


def fetch(member: Membership, source_id: UUID) -> dict:
    row = database(
        lambda c: c.execute(
            "SELECT * FROM data_sources WHERE org_id = %s AND id = %s",
            (member.org_id, source_id),
        ).fetchone()
    )
    if not row:
        raise fail(404, "not_found")
    return row


def target(row: dict, secret: str | None = None) -> Target:
    """Address check first, then the password: a forbidden address never sees a credential."""
    address = allowed_address(row["host"], row["port"])
    if secret is None:
        try:
            secret = (
                vault.unseal(row["secret"], bound(row["org_id"], row["id"]))
                if row["secret"]
                else ""
            )
        except vault.VaultError as error:
            raise SourceError(error.code) from error
    return Target(
        row["host"], address, row["port"], row["database"], row["username"], secret, row["tls"], row["ca_cert"],
        row["connect_timeout"], row["query_timeout"],
    )  # fmt: skip


def check(row: dict, secret: str | None = None) -> dict:
    """One real connection. Returns the status to show; never raises for a source that is simply down."""
    started = time.perf_counter()
    try:
        version = DRIVERS[row["kind"]][2].test(target(row, secret))
    except SourceError as error:
        return {
            "status": "auth_failed" if error.code == "auth_failed" else "disconnected",
            "error": error.code,
            "latency_ms": None,
            "version": None,
        }
    ms = round((time.perf_counter() - started) * 1000)
    return {
        "status": "degraded" if ms > SLOW_MS else "connected",
        "error": None,
        "latency_ms": ms,
        "version": version[:200],
    }


def remember(org_id, source_id, got: dict) -> None:
    ok = got["error"] is None
    database(
        lambda c: c.execute(
            """UPDATE data_sources SET status = %(s)s, checked_at = now(), latency_ms = %(ms)s, last_error = %(e)s,
                      last_ok_at = CASE WHEN %(ok)s THEN now() ELSE last_ok_at END,
                      server_version = coalesce(%(v)s, server_version),
                      errors = CASE WHEN %(ok)s THEN 0 ELSE errors + 1 END
               WHERE org_id = %(o)s AND id = %(i)s""",
            {
                "s": got["status"],
                "ms": got["latency_ms"],
                "e": got["error"],
                "v": got["version"],
                "ok": ok,
                "o": org_id,
                "i": source_id,
            },
        )
    )


@router.get("")
def listing(member: Member) -> dict:
    rows = database(
        lambda c: c.execute(
            f"SELECT {PUBLIC} FROM data_sources WHERE org_id = %s ORDER BY lower(name)",
            (member.org_id,),
        ).fetchall()
    )
    return {
        "sources": rows,
        "kinds": [
            {
                "key": k,
                "label": label,
                "group": group,
                "port": d.port,
                "query": d.query,
                "language": d.language,
            }
            for k, (label, group, d) in DRIVERS.items()
        ],
        "vault": vault.ready(),
        "can_configure": member.can("datasources", "configure"),
        "can_delete": member.can("datasources", "delete"),
        "can_execute": member.can("datasources", "execute"),
    }


def seal(payload: SourceInput, org_id, source_id) -> bytes | None:
    text = payload.secret.get_secret_value() if payload.secret else ""
    if not text:
        return None
    try:
        return vault.seal(text, bound(org_id, source_id))
    except vault.VaultError as error:
        raise fail(503, error.code) from error


def log(member: Membership, event: str, text: str, **details) -> None:
    write_event(
        member.org_id,
        "system",
        event,
        text,
        level="security",
        actor=member.username,
        details=details,
    )


@router.post("/test")
def test_unsaved(payload: SourceInput, member: Member) -> dict:
    row = {
        **payload.model_dump(exclude={"secret"}),
        "org_id": member.org_id,
        "id": None,
    }
    return check(row, payload.secret.get_secret_value() if payload.secret else "")


@router.post("", status_code=201)
def create(payload: SourceInput, member: Member) -> dict:
    new = uuid4()
    secret = seal(payload, member.org_id, new)

    def work(c):
        if (
            c.execute(
                "SELECT count(*) AS n FROM data_sources WHERE org_id = %s",
                (member.org_id,),
            ).fetchone()["n"]
            >= MAX_SOURCES
        ):
            raise fail(409, "too_many")
        c.execute(
            """INSERT INTO data_sources (org_id, id, name, kind, host, port, database, username, secret, tls, ca_cert,
                   connect_timeout, query_timeout, tags, created_by)
               VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
            (member.org_id, new, payload.name, payload.kind, payload.host, payload.port, payload.database, payload.username,
             secret, payload.tls, payload.ca_cert, payload.connect_timeout, payload.query_timeout, payload.tags, member.actor_id),
        )  # fmt: skip

    database(work)
    log(
        member,
        "datasource.created",
        f"Data source {payload.name} added",
        kind=payload.kind,
    )
    return {"id": new}


@router.put("/{source_id}", status_code=204)
def update(source_id: UUID, payload: SourceInput, member: Member) -> None:
    old = fetch(member, source_id)
    secret = seal(payload, member.org_id, source_id)
    if (
        secret is None
        and old["secret"]
        and (payload.host, payload.port, payload.kind, payload.tls)
        != (old["host"], old["port"], old["kind"], old["tls"])
    ):
        # Otherwise editing the address would send the stored password to a server of one's own choice.
        raise fail(422, "secret_required")
    database(
        lambda c: c.execute(
            """UPDATE data_sources SET name = %s, kind = %s, host = %s, port = %s, database = %s, username = %s,
                      secret = coalesce(%s, secret), tls = %s, ca_cert = CASE WHEN %s = '' THEN ca_cert ELSE %s END,
                      connect_timeout = %s, query_timeout = %s, tags = %s, status = 'untested', last_error = NULL, latency_ms = NULL
               WHERE org_id = %s AND id = %s""",
            (
                payload.name,
                payload.kind,
                payload.host,
                payload.port,
                payload.database,
                payload.username,
                secret,
                payload.tls,
                payload.ca_cert,
                payload.ca_cert,
                payload.connect_timeout,
                payload.query_timeout,
                payload.tags,
                member.org_id,
                source_id,
            ),
        )  # fmt: skip
    )
    log(
        member,
        "datasource.updated",
        f"Data source {payload.name} changed",
        kind=payload.kind,
    )


class Enabled(BaseModel):
    model_config = ConfigDict(extra="forbid")

    enabled: bool


@router.put("/{source_id}/enabled", status_code=204)
def enable(source_id: UUID, payload: Enabled, member: Member) -> None:
    row = fetch(member, source_id)
    database(
        lambda c: c.execute(
            "UPDATE data_sources SET enabled = %s WHERE org_id = %s AND id = %s",
            (payload.enabled, member.org_id, source_id),
        )
    )
    log(
        member,
        "datasource.enabled" if payload.enabled else "datasource.disabled",
        f"Data source {row['name']} {'enabled' if payload.enabled else 'disabled'}",
    )


@router.post("/{source_id}/check")
def check_saved(source_id: UUID, member: Member) -> dict:
    row = fetch(member, source_id)
    if not row["enabled"]:
        raise fail(409, "disabled")
    got = check(row)
    remember(member.org_id, source_id, got)
    return got


def remove(cursor, member: Membership, payload: dict) -> None:
    cursor.execute(
        "DELETE FROM data_sources WHERE org_id = %s AND id = %s",
        (member.org_id, payload["id"]),
    )


approvals.HANDLERS["datasource.delete"] = remove


@router.delete("/{source_id}")
def delete(source_id: UUID, member: Member) -> dict:
    row = fetch(member, source_id)

    def work(c):
        if approvals.needed(c, member.org_id, "datasource.delete"):
            return approvals.ask(
                c,
                member,
                "datasource.delete",
                f"Delete data source {row['name']}",
                {"id": str(source_id)},
            )
        remove(c, member, {"id": source_id})

    waiting = database(work)
    if not waiting:
        log(
            member,
            "datasource.deleted",
            f"Data source {row['name']} deleted",
            kind=row["kind"],
        )
    return {"state": "pending" if waiting else "deleted", "approval": waiting}


@router.get("/{source_id}/schema")
def schema(source_id: UUID, member: Member) -> dict:
    row = fetch(member, source_id)
    if not row["enabled"]:
        raise fail(409, "disabled")
    try:
        return {"tables": DRIVERS[row["kind"]][2].schema(target(row))}
    except SourceError as error:
        raise fail(502, error.code) from error


class Statement(BaseModel):
    model_config = ConfigDict(extra="forbid")

    statement: Annotated[str, Field(min_length=1, max_length=4000)]


def execute(row: dict, statement: str) -> dict:
    if not row["enabled"]:
        raise fail(409, "disabled")
    started = time.perf_counter()
    try:
        got = DRIVERS[row["kind"]][2].run(target(row), statement)
    except SourceError as error:
        raise fail(502, error.code) from error
    return {
        **got,
        "source": row["name"],
        "took_ms": round((time.perf_counter() - started) * 1000),
    }


@router.post("/{source_id}/query")
def query(source_id: UUID, payload: Statement, member: Member) -> dict:
    row = fetch(member, source_id)
    got = execute(row, payload.statement)
    log(
        member,
        "datasource.queried",
        f"Query run on {row['name']}",
        rows=len(got["rows"]),
    )
    return got


def run_saved(member: Membership, source_id: UUID, statement: str) -> dict:
    """A panel's stored statement. Whoever may open the dashboard sees its result, never the connection."""
    if not member.can("datasources", "view") or member.units is not None:
        raise fail(403, "permission_denied")
    return execute(fetch(member, source_id), statement)
