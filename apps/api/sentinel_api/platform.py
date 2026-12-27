"""Platform administration: organizations, accounts and the systems assigned to organizations.

Only accounts flagged `platform_operator` (granted with the server CLI, never through the API) reach these
routes. Every change is written to `platform_audit` and, when it concerns an organization, to that
organization's activity log. Organization data itself (assets, incidents, logs) is not readable here.
"""

import secrets
import string
from typing import Annotated, Literal
from uuid import UUID, uuid4

import psycopg
from fastapi import APIRouter, Depends, HTTPException, Response
from psycopg.errors import UniqueViolation
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb
from pydantic import BaseModel, ConfigDict, Field, field_validator
from redis.exceptions import RedisError

from .activity import write_event
from .auth import Account, BoundedBodyRoute, account, no_cache, open_to, revoke_sessions
from .credentials import derive_password, normalize_username, valid_username
from .inventory import Admin, Member
from .storage import connect_everyone, connect_postgres, narrow

router = APIRouter(
    prefix="/platform", route_class=BoundedBodyRoute, dependencies=[Depends(no_cache)]
)
systems_router = APIRouter(
    prefix="/systems", route_class=BoundedBodyRoute, dependencies=[Depends(no_cache)]
)

Mode = Literal["easy", "professional", "expert"]
Role = Literal["admin", "viewer"]
SystemKind = Literal["web_app", "network", "server", "application", "other"]
Environment = Literal["production", "staging", "development", "lab"]
SLUG = r"^[a-z0-9][a-z0-9-]{1,38}[a-z0-9]$"
CONTROL = set(range(0, 32)) | {127}
ALPHABET = string.ascii_letters + string.digits
MAX_ORGS = 500
MAX_ACCOUNTS = 5000
MAX_SYSTEMS_PER_ORG = 500


def fail(status: int, code: str) -> HTTPException:
    return HTTPException(status, {"code": code}, headers={"Cache-Control": "no-store"})


def unavailable() -> HTTPException:
    return HTTPException(
        503, "Service temporarily unavailable", headers={"Cache-Control": "no-store"}
    )


def operator(user: Annotated[Account, Depends(account)]) -> Account:
    open_to(user)
    if not user.platform_operator:
        raise HTTPException(403, "Platform operator required")
    return user


Operator = Annotated[Account, Depends(operator)]


def plain(value: str) -> str:
    value = value.strip()
    if any(ord(ch) in CONTROL for ch in value):
        raise ValueError("control characters are not allowed")
    return value


def one_time_password() -> str:
    """20 random letters and digits (~119 bits). Shown once; the person must replace it at sign-in."""
    return "".join(secrets.choice(ALPHABET) for _ in range(20))


def issue_code(connection, account_id) -> str | None:
    from . import mfa

    return mfa.issue_if_due(connection.cursor(row_factory=dict_row), account_id)


def audit(connection, actor: str, action: str, target: str, details: dict) -> None:
    connection.execute(
        "INSERT INTO platform_audit (actor, action, target, details) VALUES (%s, %s, %s, %s)",
        (actor, action, target, Jsonb(details)),
    )


# ---------- organizations ----------


class OrgInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    slug: str = Field(pattern=SLUG)
    display_name: str = Field(min_length=1, max_length=120)

    _clean = field_validator("display_name")(plain)


class OrgPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")

    display_name: str = Field(min_length=1, max_length=120)

    _clean = field_validator("display_name")(plain)


@router.get("/overview")
def overview(user: Operator):
    try:
        with connect_everyone() as connection:
            connection.row_factory = dict_row
            orgs = connection.execute(
                """SELECT o.id, o.slug, COALESCE(o.display_name, o.slug) AS display_name, o.created_at,
                          (SELECT count(*) FROM memberships m WHERE m.org_id = o.id) AS members,
                          (SELECT count(*) FROM assets a WHERE a.org_id = o.id) AS assets,
                          (SELECT count(*) FROM systems s WHERE s.org_id = o.id) AS systems
                   FROM organizations o ORDER BY o.slug LIMIT %s""",
                (MAX_ORGS,),
            ).fetchall()
            accounts = connection.execute(
                """SELECT a.id, a.username, a.experience_mode AS mode, a.platform_operator,
                          a.disabled, a.must_change_password, a.created_at,
                          m.org_id, m.role, COALESCE(o.display_name, o.slug) AS org_name
                   FROM local_accounts a
                   LEFT JOIN memberships m ON m.account_id = a.id
                   LEFT JOIN organizations o ON o.id = m.org_id
                   ORDER BY a.username LIMIT %s""",
                (MAX_ACCOUNTS,),
            ).fetchall()
            systems = connection.execute(
                """SELECT s.org_id, s.id, s.name, s.kind, s.location, s.environment, s.description,
                          s.created_by, s.created_at, COALESCE(o.display_name, o.slug) AS org_name
                   FROM systems s JOIN organizations o ON o.id = s.org_id
                   ORDER BY org_name, s.name LIMIT 2000"""
            ).fetchall()
            events = connection.execute(
                "SELECT at, actor, action, target, details FROM platform_audit ORDER BY id DESC LIMIT 100"
            ).fetchall()
    except psycopg.Error as error:
        raise unavailable() from error
    return {
        "organizations": orgs,
        "accounts": accounts,
        "systems": systems,
        "audit": events,
        "me": user.username,
    }


@router.post("/organizations", status_code=201)
def create_org(payload: OrgInput, user: Operator):
    org_id = uuid4()
    try:
        with connect_everyone() as connection:
            if (
                connection.execute("SELECT count(*) FROM organizations").fetchone()[0]
                >= MAX_ORGS
            ):
                raise fail(409, "too_many")
            connection.execute(
                "INSERT INTO organizations (id, slug, display_name) VALUES (%s, %s, %s)",
                (org_id, payload.slug, payload.display_name),
            )
            audit(
                connection,
                user.username,
                "organization.created",
                payload.slug,
                {"name": payload.display_name},
            )
    except UniqueViolation as error:
        raise fail(409, "duplicate_slug") from error
    except psycopg.Error as error:
        raise unavailable() from error
    write_event(
        org_id,
        "system",
        "organization.created",
        f"Organization {payload.display_name} created by platform operator {user.username}",
        level="security",
        actor=user.username,
    )
    return {"id": org_id}


@router.patch("/organizations/{org_id}", status_code=204)
def rename_org(org_id: UUID, payload: OrgPatch, user: Operator):
    try:
        with connect_everyone() as connection:
            row = connection.execute(
                "UPDATE organizations SET display_name = %s WHERE id = %s RETURNING slug",
                (payload.display_name, org_id),
            ).fetchone()
            if not row:
                raise fail(404, "not_found")
            audit(
                connection,
                user.username,
                "organization.renamed",
                row[0],
                {"name": payload.display_name},
            )
    except psycopg.Error as error:
        raise unavailable() from error
    return Response(status_code=204)


# ---------- accounts ----------


class AccountInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    username: str = Field(min_length=3, max_length=64)
    org_id: UUID | None = None
    role: Role = "viewer"
    mode: Mode = "professional"

    @field_validator("username")
    @classmethod
    def username_rules(cls, value: str) -> str:
        value = normalize_username(value)
        if not valid_username(value):
            raise ValueError("invalid username")
        return value


class AccountPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")

    # `org_id` absent: unchanged; null: remove from its organization.
    org_id: UUID | None = None
    detach: bool = False
    role: Role | None = None
    mode: Mode | None = None
    disabled: bool | None = None


def org_exists(connection, org_id: UUID) -> bool:
    return (
        connection.execute(
            "SELECT 1 FROM organizations WHERE id = %s", (org_id,)
        ).fetchone()
        is not None
    )


@router.post("/accounts", status_code=201)
def create_account(payload: AccountInput, user: Operator):
    password = one_time_password()
    salt = secrets.token_bytes(16)
    account_id = uuid4()
    try:
        with connect_everyone() as connection:
            if (
                connection.execute("SELECT count(*) FROM local_accounts").fetchone()[0]
                >= MAX_ACCOUNTS
            ):
                raise fail(409, "too_many")
            if payload.org_id and not org_exists(connection, payload.org_id):
                raise fail(404, "org_not_found")
            connection.execute(
                """INSERT INTO local_accounts (id, username, password_salt, password_hash,
                       experience_mode, must_change_password)
                   VALUES (%s, %s, %s, %s, %s, true)""",
                (
                    account_id,
                    payload.username,
                    salt,
                    derive_password(password, salt),
                    payload.mode,
                ),
            )
            if payload.org_id:
                connection.execute(
                    "INSERT INTO memberships VALUES (%s, %s, %s)",
                    (account_id, payload.org_id, payload.role),
                )
            code = issue_code(connection, account_id)
            audit(
                connection,
                user.username,
                "account.created",
                payload.username,
                {
                    "org_id": str(payload.org_id) if payload.org_id else None,
                    "role": payload.role,
                    "mode": payload.mode,
                },
            )
    except UniqueViolation as error:
        raise fail(409, "duplicate_username") from error
    except psycopg.Error as error:
        raise unavailable() from error
    if payload.org_id:
        write_event(
            payload.org_id,
            "auth",
            "account.created",
            f"Account {payload.username} ({payload.role}) added by platform operator {user.username}",
            level="security",
            actor=user.username,
        )
    # The only time this password exists outside the hash. Never logged or audited.
    return {
        "id": account_id,
        "username": payload.username,
        "one_time_password": password,
        "enrollment_code": code,
    }


@router.patch("/accounts/{account_id}", status_code=204)
def update_account(account_id: UUID, payload: AccountPatch, user: Operator):
    if account_id == user.id and (payload.disabled or payload.detach or payload.org_id):
        # An operator cannot lock themselves out or move themselves between organizations here.
        raise fail(409, "self_change")
    changes: dict = {}
    end_sessions = False
    try:
        with connect_everyone() as connection:
            row = connection.execute(
                """SELECT a.username, m.org_id FROM local_accounts a
                   LEFT JOIN memberships m ON m.account_id = a.id WHERE a.id = %s""",
                (account_id,),
            ).fetchone()
            if not row:
                raise fail(404, "not_found")
            username, current_org = row
            if payload.mode:
                connection.execute(
                    "UPDATE local_accounts SET experience_mode = %s WHERE id = %s",
                    (payload.mode, account_id),
                )
                # The operator's assignment is the newer decision: drop the person's own override.
                connection.execute(
                    "UPDATE user_preferences SET mode = NULL WHERE account_id = %s",
                    (account_id,),
                )
                changes["mode"] = payload.mode
            if payload.disabled is not None:
                connection.execute(
                    "UPDATE local_accounts SET disabled = %s WHERE id = %s",
                    (payload.disabled, account_id),
                )
                changes["disabled"] = payload.disabled
                end_sessions = payload.disabled
            if payload.detach:
                connection.execute(
                    "DELETE FROM memberships WHERE account_id = %s", (account_id,)
                )
                changes["organization"] = None
                end_sessions = True
            elif payload.org_id:
                if not org_exists(connection, payload.org_id):
                    raise fail(404, "org_not_found")
                role = payload.role or "viewer"
                connection.execute(
                    """INSERT INTO memberships VALUES (%s, %s, %s)
                       ON CONFLICT (account_id) DO UPDATE SET org_id = EXCLUDED.org_id, role = EXCLUDED.role""",
                    (account_id, payload.org_id, role),
                )
                changes["organization"] = str(payload.org_id)
                changes["role"] = role
                end_sessions = end_sessions or payload.org_id != current_org
            elif payload.role:
                updated = connection.execute(
                    "UPDATE memberships SET role = %s WHERE account_id = %s",
                    (payload.role, account_id),
                ).rowcount
                if not updated:
                    raise fail(409, "no_organization")
                changes["role"] = payload.role
            if not changes:
                raise fail(422, "nothing_to_change")
            audit(connection, user.username, "account.updated", username, changes)
    except psycopg.Error as error:
        raise unavailable() from error
    if end_sessions:
        try:
            revoke_sessions(account_id)
        except RedisError as error:
            raise unavailable() from error
    for org in {current_org, payload.org_id} - {None}:
        write_event(
            org,
            "auth",
            "account.updated",
            f"Account {username} changed by platform operator {user.username}: "
            + ", ".join(f"{k}={v}" for k, v in changes.items()),
            level="security",
            actor=user.username,
        )
    return Response(status_code=204)


@router.post("/accounts/{account_id}/reset-password")
def reset_password(account_id: UUID, user: Operator):
    if account_id == user.id:
        raise fail(409, "self_change")
    password = one_time_password()
    salt = secrets.token_bytes(16)
    try:
        with connect_everyone() as connection:
            row = connection.execute(
                """UPDATE local_accounts SET password_salt = %s, password_hash = %s, must_change_password = true
                   WHERE id = %s AND auth_source = 'local' RETURNING username""",
                (salt, derive_password(password, salt), account_id),
            ).fetchone()
            if not row:
                raise fail(404, "not_found")
            org = connection.execute(
                "SELECT org_id FROM memberships WHERE account_id = %s", (account_id,)
            ).fetchone()
            audit(connection, user.username, "account.password_reset", row[0], {})
        revoke_sessions(account_id)
    except psycopg.Error as error:
        raise unavailable() from error
    except RedisError as error:
        raise unavailable() from error
    if org:
        write_event(
            org[0],
            "auth",
            "account.password_reset",
            f"One-time password issued for {row[0]} by platform operator {user.username}; sessions ended",
            level="security",
            actor=user.username,
        )
    return {"username": row[0], "one_time_password": password}


@router.post("/accounts/{account_id}/enrollment-code")
def enrollment_code(account_id: UUID, user: Operator):
    """For an administrator who has to set up the second factor. An operator's own comes from the server only."""
    if account_id == user.id:
        raise fail(409, "self_change")
    try:
        with connect_everyone() as connection:
            row = connection.execute(
                "SELECT username FROM local_accounts WHERE id = %s", (account_id,)
            ).fetchone()
            if not row:
                raise fail(404, "not_found")
            code = issue_code(connection, account_id)
            if not code:
                raise fail(409, "enrollment_not_needed")
            audit(connection, user.username, "account.enrollment_code", row[0], {})
    except psycopg.Error as error:
        raise unavailable() from error
    return {"username": row[0], "enrollment_code": code}


# ---------- systems ----------


class SystemInput(BaseModel):
    model_config = ConfigDict(extra="forbid")

    name: str = Field(min_length=1, max_length=120)
    kind: SystemKind
    location: str = Field(min_length=1, max_length=300)
    environment: Environment = "production"
    description: str = Field(default="", max_length=2000)

    _clean = field_validator("name", "location")(plain)

    @field_validator("description")
    @classmethod
    def no_controls(cls, value: str) -> str:
        if any(ord(ch) in CONTROL - {9, 10, 13} for ch in value):
            raise ValueError("control characters are not allowed")
        return value.strip()


class PlatformSystemInput(SystemInput):
    org_id: UUID


def insert_system(org_id: UUID, payload: SystemInput, actor: str) -> UUID:
    system_id = uuid4()
    try:
        with connect_postgres() as connection:
            if not org_exists(connection, org_id):
                raise fail(404, "org_not_found")
            count = connection.execute(
                "SELECT count(*) FROM systems WHERE org_id = %s", (org_id,)
            ).fetchone()[0]
            if count >= MAX_SYSTEMS_PER_ORG:
                raise fail(409, "too_many")
            connection.execute(
                """INSERT INTO systems (org_id, id, name, kind, location, environment, description, created_by)
                   VALUES (%s, %s, %s, %s, %s, %s, %s, %s)""",
                (
                    org_id,
                    system_id,
                    payload.name,
                    payload.kind,
                    payload.location,
                    payload.environment,
                    payload.description,
                    actor,
                ),
            )
            audit(
                connection,
                actor,
                "system.assigned",
                payload.name,
                {"org_id": str(org_id), "kind": payload.kind},
            )
    except UniqueViolation as error:
        raise fail(409, "duplicate_name") from error
    except psycopg.Error as error:
        raise unavailable() from error
    write_event(
        org_id,
        "system",
        "system.assigned",
        f"System {payload.name} ({payload.kind}, {payload.location}) assigned by {actor}",
        actor=actor,
    )
    return system_id


def remove_system(org_id: UUID, system_id: UUID, actor: str) -> None:
    try:
        with connect_postgres() as connection:
            row = connection.execute(
                "DELETE FROM systems WHERE org_id = %s AND id = %s RETURNING name",
                (org_id, system_id),
            ).fetchone()
            if not row:
                raise fail(404, "not_found")
            audit(connection, actor, "system.removed", row[0], {"org_id": str(org_id)})
    except psycopg.Error as error:
        raise unavailable() from error
    write_event(
        org_id,
        "system",
        "system.removed",
        f"System {row[0]} removed by {actor}",
        actor=actor,
    )


@router.post("/systems", status_code=201)
def platform_create_system(payload: PlatformSystemInput, user: Operator):
    narrow(payload.org_id)
    return {"id": insert_system(payload.org_id, payload, user.username)}


@router.delete("/organizations/{org_id}/systems/{system_id}", status_code=204)
def platform_delete_system(org_id: UUID, system_id: UUID, user: Operator):
    narrow(org_id)
    remove_system(org_id, system_id, user.username)
    return Response(status_code=204)


# Members see their own organization's systems; organization admins may manage them too.
@systems_router.get("")
def list_systems(member: Member):
    try:
        with connect_postgres() as connection:
            connection.row_factory = dict_row
            rows = connection.execute(
                """SELECT id, name, kind, location, environment, description, created_by, created_at
                   FROM systems WHERE org_id = %s ORDER BY name""",
                (member.org_id,),
            ).fetchall()
    except psycopg.Error as error:
        raise unavailable() from error
    return {"systems": rows, "role": member.role}


@systems_router.post("", status_code=201)
def create_system(payload: SystemInput, member: Admin):
    return {"id": insert_system(member.org_id, payload, member.username)}


@systems_router.delete("/{system_id}", status_code=204)
def delete_system(system_id: UUID, member: Admin):
    remove_system(member.org_id, system_id, member.username)
    return Response(status_code=204)
