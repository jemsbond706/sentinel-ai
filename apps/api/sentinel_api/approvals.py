"""Four-eyes approval (`/approvals`): sensitive operations wait for a second person.

An organization chooses which operations need approval. The person who asked can never decide, and the
operation runs only at the moment of approval, with the rights checked again then.
"""

from __future__ import annotations

from collections.abc import Callable
from typing import Annotated, Literal
from uuid import UUID, uuid4

import psycopg
from fastapi import APIRouter, Depends, HTTPException
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from pydantic import BaseModel, ConfigDict, Field

from .activity import write_event
from .auth import BoundedBodyRoute, no_cache
from .inventory import Member, Membership
from .storage import connect_postgres

router = APIRouter(
    prefix="/approvals",
    tags=["approvals"],
    route_class=BoundedBodyRoute,
    dependencies=[Depends(no_cache)],
)
KINDS = ("datasource.delete", "role.elevate")
Kind = Literal["datasource.delete", "role.elevate"]
# kind -> function(cursor, org_id, payload) that carries the operation out inside the approval's transaction.
HANDLERS: dict[str, Callable] = {}


def needed(cursor, org_id, kind: str) -> bool:
    row = cursor.execute(
        "SELECT kinds FROM approval_policy WHERE org_id = %s", (org_id,)
    ).fetchone()
    return bool(row) and kind in row["kinds"]


def ask(cursor, member: Membership, kind: str, summary: str, payload: dict) -> UUID:
    new = uuid4()
    cursor.execute(
        "INSERT INTO approvals (org_id, id, kind, summary, payload, requested_by) VALUES (%s, %s, %s, %s, %s, %s)",
        (member.org_id, new, kind, summary[:300], Jsonb(payload), member.actor_id),
    )
    write_event(
        member.org_id,
        "security",
        "approval.requested",
        summary,
        level="security",
        actor=member.username,
        details={"kind": kind},
    )
    return new


def database(work):
    try:
        with (
            connect_postgres() as connection,
            connection.cursor(row_factory=dict_row) as cursor,
        ):
            return work(cursor)
    except psycopg.Error as error:
        raise HTTPException(503, {"code": "database_unavailable"}) from error


@router.get("")
def listing(member: Member) -> dict:
    def work(c):
        rows = c.execute(
            """SELECT p.id, p.kind, p.summary, p.requested_at, p.state, p.decided_at, r.username AS requested_by,
                      d.username AS decided_by, p.requested_by = %(a)s AS mine
               FROM approvals p JOIN local_accounts r ON r.id = p.requested_by LEFT JOIN local_accounts d ON d.id = p.decided_by
               WHERE p.org_id = %(o)s ORDER BY (p.state = 'pending') DESC, p.requested_at DESC LIMIT 200""",
            {"o": member.org_id, "a": member.actor_id},
        ).fetchall()
        policy = c.execute(
            "SELECT kinds FROM approval_policy WHERE org_id = %s", (member.org_id,)
        ).fetchone()
        return {
            "approvals": rows,
            "policy": policy["kinds"] if policy else [],
            "kinds": KINDS,
        }

    return {
        **database(work),
        "can_decide": member.can("approvals", "approve"),
        "can_configure": member.can("approvals", "configure"),
    }


class Policy(BaseModel):
    model_config = ConfigDict(extra="forbid")

    kinds: Annotated[list[Kind], Field(max_length=len(KINDS))]


@router.put("/policy")
def policy(payload: Policy, member: Member) -> dict:
    kinds = sorted(set(payload.kinds))
    database(
        lambda c: c.execute(
            "INSERT INTO approval_policy VALUES (%s, %s) ON CONFLICT (org_id) DO UPDATE SET kinds = EXCLUDED.kinds",
            (member.org_id, kinds),
        )
    )
    write_event(
        member.org_id,
        "security",
        "approval.policy",
        f"Operations that need approval: {', '.join(kinds) or 'none'}",
        level="security",
        actor=member.username,
    )
    return {"kinds": kinds}


class Decision(BaseModel):
    model_config = ConfigDict(extra="forbid")

    approve: bool


@router.post("/{approval_id}/decision")
def decide(approval_id: UUID, payload: Decision, member: Member) -> dict:
    def work(c):
        row = c.execute(
            "SELECT * FROM approvals WHERE org_id = %s AND id = %s FOR UPDATE",
            (member.org_id, approval_id),
        ).fetchone()
        if not row:
            raise HTTPException(404, {"code": "not_found"})
        if row["state"] != "pending":
            raise HTTPException(409, {"code": "already_decided"})
        if row["requested_by"] == member.actor_id:
            raise HTTPException(403, {"code": "own_request"})
        if payload.approve:
            HANDLERS[row["kind"]](c, member, row["payload"])
        state = "approved" if payload.approve else "rejected"
        c.execute(
            "UPDATE approvals SET state = %s, decided_by = %s, decided_at = now() WHERE org_id = %s AND id = %s",
            (state, member.actor_id, member.org_id, approval_id),
        )
        return state, row["summary"]

    state, summary = database(work)
    write_event(
        member.org_id,
        "security",
        f"approval.{state}",
        f"{summary}: {state}",
        level="security",
        actor=member.username,
    )
    return {"state": state}
