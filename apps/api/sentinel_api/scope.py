"""Scope Manager API: authorization records for security assessment, and the scope check that any
future assessment tool must pass first. Nothing here scans, connects to or resolves a target."""

from datetime import UTC, datetime, time
from typing import Annotated, Literal
from uuid import UUID, uuid4

import psycopg
from fastapi import APIRouter, Depends, HTTPException, Query, Response
from psycopg.rows import dict_row
from pydantic import BaseModel, ConfigDict, Field, field_validator

from . import scope_policy
from .activity import write_event
from .auth import BoundedBodyRoute, no_cache
from .inventory import Admin, Member
from .storage import connect_postgres

router = APIRouter(
    prefix="/scope",
    tags=["scope manager"],
    route_class=BoundedBodyRoute,
    dependencies=[Depends(no_cache)],
)

MAX_TARGETS = 50


class AuthorizationInput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    title: str = Field(min_length=3, max_length=120)
    target_owner: str = Field(min_length=2, max_length=120)
    legal_basis: Literal["own_assets", "written_contract", "internal_policy"]
    evidence_sha256: str | None = Field(default=None, pattern=r"^[0-9a-fA-F]{64}$")
    notes: str = Field(default="", max_length=1000)
    valid_from: datetime
    valid_to: datetime
    max_rps: int = Field(ge=1, le=100)
    window_start: time | None = None
    window_end: time | None = None
    include: list[str] = Field(min_length=1, max_length=MAX_TARGETS)
    exclude: list[str] = Field(default_factory=list, max_length=MAX_TARGETS)
    attestation: Literal[True]

    @field_validator("valid_from", "valid_to")
    @classmethod
    def aware(cls, value: datetime) -> datetime:
        return value if value.tzinfo else value.replace(tzinfo=UTC)


class RevokeInput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    reason: str = Field(min_length=3, max_length=300)


class ApproveInput(BaseModel):
    model_config = ConfigDict(extra="forbid")
    attestation: Literal[True]


class CheckInput(BaseModel):
    model_config = ConfigDict(extra="forbid", str_strip_whitespace=True)
    target: str = Field(min_length=1, max_length=253)


def invalid(code: str, value: str = "") -> HTTPException:
    return HTTPException(422, {"code": code, "value": value[:100]})


def parse_all(values: list[str]) -> list[scope_policy.Target]:
    parsed = []
    for value in values:
        try:
            parsed.append(scope_policy.parse_target(value))
        except scope_policy.TargetError as error:
            raise invalid(error.code, value) from error
    return list({(t.kind, t.value): t for t in parsed}.values())


def record(connection, member, authorization_id, action, detail=""):
    connection.execute(
        """INSERT INTO scope_events (org_id, authorization_id, actor_id, action, detail)
           VALUES (%s, %s, %s, %s, %s)""",
        (member.org_id, authorization_id, member.actor_id, action, detail[:300]),
    )


FIELDS = """a.id, a.title, a.target_owner, a.legal_basis, a.evidence_sha256, a.notes, a.valid_from,
    a.valid_to, a.max_rps, a.window_start, a.window_end, a.state, a.created_at, a.approved_at,
    a.revoked_at, a.revoke_reason, creator.username AS created_by, approver.username AS approved_by,
    revoker.username AS revoked_by"""
JOINS = """LEFT JOIN local_accounts creator ON creator.id = a.created_by
    LEFT JOIN local_accounts approver ON approver.id = a.approved_by
    LEFT JOIN local_accounts revoker ON revoker.id = a.revoked_by"""


def status(row: dict, now: datetime) -> str:
    if row["state"] != "approved":
        return row["state"]
    if now < row["valid_from"]:
        return "scheduled"
    if now >= row["valid_to"]:
        return "expired"
    return "active"


def load(connection, org_id: UUID, authorization_id: UUID | None = None) -> list[dict]:
    with connection.cursor(row_factory=dict_row) as cursor:
        rows = cursor.execute(
            f"""SELECT {FIELDS} FROM scope_authorizations a {JOINS}
                WHERE a.org_id = %s AND (%s::uuid IS NULL OR a.id = %s::uuid)
                ORDER BY a.created_at DESC LIMIT 200""",
            (org_id, authorization_id, authorization_id),
        ).fetchall()
        targets = cursor.execute(
            """SELECT authorization_id, kind, value, excluded FROM scope_targets
               WHERE org_id = %s AND (%s::uuid IS NULL OR authorization_id = %s::uuid)
               ORDER BY excluded, kind, value""",
            (org_id, authorization_id, authorization_id),
        ).fetchall()
    now = datetime.now(UTC)
    by_id = {row["id"]: {**row, "include": [], "exclude": []} for row in rows}
    for target in targets:
        entry = by_id.get(target["authorization_id"])
        if entry is not None:
            entry["exclude" if target["excluded"] else "include"].append(
                target["value"]
            )
    for entry in by_id.values():
        entry["status"] = status(entry, now)
        for key in ("window_start", "window_end"):
            entry[key] = entry[key].strftime("%H:%M") if entry[key] else None
    return list(by_id.values())


@router.get("/authorizations")
def list_authorizations(member: Member):
    with connect_postgres() as connection:
        return {"authorizations": load(connection, member.org_id), "role": member.role}


@router.post("/authorizations", status_code=201)
def create_authorization(payload: AuthorizationInput, member: Admin):
    if payload.valid_to <= payload.valid_from:
        raise invalid("invalid_period")
    if (payload.valid_to - payload.valid_from).days > 366:
        raise invalid("period_too_long")
    if payload.valid_to <= datetime.now(UTC):
        raise invalid("already_expired")
    if (payload.window_start is None) != (payload.window_end is None):
        raise invalid("invalid_window")
    include = parse_all(payload.include)
    exclude = parse_all(payload.exclude)
    for excluded in exclude:
        if not any(
            scope_policy.touches(excluded, t) or scope_policy.covers(t, excluded)
            for t in include
        ):
            raise invalid("exclusion_outside_scope", excluded.value)
    authorization_id = uuid4()
    with connect_postgres() as connection:
        connection.execute(
            """INSERT INTO scope_authorizations
               (org_id, id, title, target_owner, legal_basis, evidence_sha256, notes, valid_from,
                valid_to, max_rps, window_start, window_end, created_by)
               VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)""",
            (
                member.org_id,
                authorization_id,
                payload.title,
                payload.target_owner,
                payload.legal_basis,
                payload.evidence_sha256.lower() if payload.evidence_sha256 else None,
                payload.notes,
                payload.valid_from,
                payload.valid_to,
                payload.max_rps,
                payload.window_start,
                payload.window_end,
                member.actor_id,
            ),
        )
        with connection.cursor() as cursor:
            cursor.executemany(
                """INSERT INTO scope_targets (org_id, authorization_id, kind, value, excluded)
                   VALUES (%s, %s, %s, %s, %s)""",
                [
                    (member.org_id, authorization_id, t.kind, t.value, False)
                    for t in include
                ]
                + [
                    (member.org_id, authorization_id, t.kind, t.value, True)
                    for t in exclude
                ],
            )
        record(
            connection, member, authorization_id, "created", f"{len(include)} targets"
        )
        created = load(connection, member.org_id, authorization_id)[0]
    write_event(
        member.org_id,
        "scope",
        "authorization.created",
        f"Authorization draft '{payload.title}' created with {len(include)} targets",
        actor=member.username,
        details={"authorization_id": authorization_id},
    )
    return created


def locked(connection, member, authorization_id) -> tuple:
    row = connection.execute(
        """SELECT state, created_by, title FROM scope_authorizations
           WHERE org_id = %s AND id = %s FOR UPDATE""",
        (member.org_id, authorization_id),
    ).fetchone()
    if row is None:
        raise HTTPException(404, "Authorization not found")
    return row


@router.post("/authorizations/{authorization_id}/approve")
def approve(authorization_id: UUID, payload: ApproveInput, member: Admin):
    with connect_postgres() as connection:
        state, created_by, title = locked(connection, member, authorization_id)
        if state != "draft":
            raise HTTPException(409, {"code": "not_draft"})
        if created_by == member.actor_id:
            raise HTTPException(409, {"code": "four_eyes"})
        connection.execute(
            """UPDATE scope_authorizations SET state = 'approved', approved_by = %s,
                   approved_at = clock_timestamp() WHERE org_id = %s AND id = %s""",
            (member.actor_id, member.org_id, authorization_id),
        )
        record(connection, member, authorization_id, "approved")
        approved = load(connection, member.org_id, authorization_id)[0]
    write_event(
        member.org_id,
        "scope",
        "authorization.approved",
        f"Authorization '{title}' approved",
        level="security",
        actor=member.username,
        details={"authorization_id": authorization_id},
    )
    return approved


@router.post("/authorizations/{authorization_id}/revoke")
def revoke(authorization_id: UUID, payload: RevokeInput, member: Admin):
    with connect_postgres() as connection:
        state, _, title = locked(connection, member, authorization_id)
        if state == "revoked":
            raise HTTPException(409, {"code": "already_revoked"})
        connection.execute(
            """UPDATE scope_authorizations SET state = 'revoked', revoked_by = %s,
                   revoked_at = clock_timestamp(), revoke_reason = %s
               WHERE org_id = %s AND id = %s""",
            (member.actor_id, payload.reason, member.org_id, authorization_id),
        )
        record(connection, member, authorization_id, "revoked", payload.reason)
        revoked = load(connection, member.org_id, authorization_id)[0]
    write_event(
        member.org_id,
        "scope",
        "authorization.revoked",
        f"Authorization '{title}' revoked",
        level="security",
        actor=member.username,
        details={"authorization_id": authorization_id},
    )
    return revoked


@router.delete("/authorizations/{authorization_id}", status_code=204)
def delete_draft(authorization_id: UUID, member: Admin):
    with connect_postgres() as connection:
        state, _, title = locked(connection, member, authorization_id)
        if state != "draft":
            # Approved or revoked records are evidence; they are revoked, never deleted.
            raise HTTPException(409, {"code": "not_draft"})
        connection.execute(
            "DELETE FROM scope_authorizations WHERE org_id = %s AND id = %s",
            (member.org_id, authorization_id),
        )
        record(connection, member, authorization_id, "deleted", title)
    write_event(
        member.org_id,
        "scope",
        "authorization.deleted",
        f"Authorization draft '{title}' deleted",
        level="warning",
        actor=member.username,
    )
    return Response(status_code=204, headers={"Cache-Control": "no-store"})


def policy_view(entry: dict) -> scope_policy.Authorization:
    def parsed(values):
        out = []
        for value in values:
            try:
                out.append(scope_policy.parse_target(value))
            except scope_policy.TargetError:
                continue  # rules tightened since storage: an invalid stored target never matches
        return out

    def clock(value):
        return time.fromisoformat(value) if value else None

    return scope_policy.Authorization(
        id=str(entry["id"]),
        state=entry["state"],
        valid_from=entry["valid_from"],
        valid_to=entry["valid_to"],
        window_start=clock(entry["window_start"]),
        window_end=clock(entry["window_end"]),
        include=parsed(entry["include"]),
        exclude=parsed(entry["exclude"]),
    )


@router.post("/check")
def check(payload: CheckInput, member: Member):
    try:
        with connect_postgres() as connection:
            entries = load(connection, member.org_id)
            decision = scope_policy.decide(
                payload.target, [policy_view(e) for e in entries], datetime.now(UTC)
            )
            if decision.authorization_id:
                record(
                    connection,
                    member,
                    UUID(decision.authorization_id),
                    "checked",
                    payload.target,
                )
    except psycopg.Error as error:
        raise HTTPException(503, "Scope check unavailable") from error
    write_event(
        member.org_id,
        "scope",
        "scope.checked",
        f"Scope check for {payload.target[:80]}: {'allowed' if decision.allowed else 'denied'} ({decision.reason})",
        level="info" if decision.allowed else "warning",
        actor=member.username,
    )
    return {
        "target": payload.target,
        "allowed": decision.allowed,
        "reason": decision.reason,
        "authorization_id": decision.authorization_id,
    }


@router.get("/events")
def events(member: Admin, limit: Annotated[int, Query(ge=1, le=200)] = 100):
    with (
        connect_postgres() as connection,
        connection.cursor(row_factory=dict_row) as cursor,
    ):
        return cursor.execute(
            """SELECT e.id, e.authorization_id, a.username AS actor, e.action, e.detail, e.occurred_at
               FROM scope_events e LEFT JOIN local_accounts a ON a.id = e.actor_id
               WHERE e.org_id = %s ORDER BY e.id DESC LIMIT %s""",
            (member.org_id, limit),
        ).fetchall()
