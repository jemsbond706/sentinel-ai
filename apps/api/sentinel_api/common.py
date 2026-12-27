"""What the intelligence modules share: one database wrapper, one error shape, one way to write the log."""

from __future__ import annotations

from contextvars import ContextVar
from datetime import UTC, datetime
from typing import Annotated
from uuid import UUID

import psycopg
from fastapi import HTTPException
from psycopg.rows import dict_row
from pydantic import BaseModel, ConfigDict, StringConstraints

from .activity import write_event
from .storage import connect_everyone, connect_postgres

SEVERITIES = ("critical", "high", "medium", "low", "information")
RANK = {name: 4 - i for i, name in enumerate(SEVERITIES)}


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)


def Text(most: int, least: int = 0):
    # NUL is refused here: PostgreSQL cannot store it, and the request would end as an outage instead of a 422.
    return Annotated[
        str, StringConstraints(min_length=least, max_length=most, pattern=r"^[^\x00]*$")
    ]


def fail(status: int, code: str, **detail) -> HTTPException:
    return HTTPException(
        status, {"code": code, **detail}, headers={"Cache-Control": "no-store"}
    )


def database(work, everyone: bool = False):
    """Run `work(cursor)` in one transaction. A database failure never shows its own text. `everyone`: see storage."""
    try:
        with (
            (connect_everyone if everyone else connect_postgres)() as connection,
            connection.cursor(row_factory=dict_row) as cursor,
        ):
            return work(cursor)
    except psycopg.DataError as error:
        # A NUL byte, a number out of range: the request is wrong, the database is well.
        raise fail(422, "invalid_value") from error
    except psycopg.Error as error:
        raise fail(503, "database_unavailable") from error


# The scheduled run this code is part of: (organization, job, slot).
RUN: ContextVar[tuple | None] = ContextVar("run", default=None)


class Cancelled(Exception):
    """Somebody cancelled the run: its transaction goes back, so nothing is half done and nothing is lost."""


def checkpoint(cursor) -> None:
    run = RUN.get()
    if run and cursor.execute("SELECT 1 FROM job_runs WHERE org_id = %s AND key = %s AND slot = %s AND state = 'cancelled'", run).fetchone():  # fmt: skip
        raise Cancelled


def now() -> datetime:
    return datetime.now(UTC)


def log(member, category: str, action: str, text: str, level="info", **details) -> None:
    write_event(
        member.org_id,
        category,
        action,
        text,
        level=level,
        actor=member.username,
        details=details,
    )


def one(cursor, table: str, org_id: UUID, row_id: UUID, lock: bool = False) -> dict:
    """The organization's own row, or 404: a foreign id looks exactly like a missing one."""
    row = cursor.execute(
        f"SELECT * FROM {table} WHERE org_id = %s AND id = %s{' FOR UPDATE' if lock else ''}",
        (org_id, row_id),
    ).fetchone()
    if not row:
        raise fail(404, "not_found")
    return row


def person(cursor, org_id: UUID, account_id: UUID | None) -> None:
    """An owner must belong to the organization."""
    if (
        account_id
        and not cursor.execute(
            "SELECT 1 FROM memberships WHERE org_id = %s AND account_id = %s",
            (org_id, account_id),
        ).fetchone()
    ):
        raise fail(422, "person_not_found")
